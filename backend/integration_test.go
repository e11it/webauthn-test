package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func newTestApp(t *testing.T) *App {
	t.Helper()
	cfg := Config{
		Addr:          ":0",
		RPID:          "localhost",
		RPOrigin:      "http://localhost:8080",
		RPDisplayName: "Tablet Kiosk",
		AdminToken:    "test-admin-token",
		DBPath:        filepath.Join(t.TempDir(), "test.db"),
		SessionTTL:    3600,
		AccessTTL:     60,
		RefreshTTL:    120,
		CORSOrigin:    "http://localhost:8080",
	}
	app, err := newApp(cfg)
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	return app
}

func requestJSON(t *testing.T, h http.Handler, method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestEnrollmentApproveAndOneTimeToken(t *testing.T) {
	app := newTestApp(t)
	h := app.routes()

	create := requestJSON(t, h, "POST", "/api/enroll/request", map[string]string{"label": "Reception iPad"}, nil)
	if create.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", create.Code, create.Body.String())
	}
	var created map[string]string
	_ = json.Unmarshal(create.Body.Bytes(), &created)
	requestID := created["requestId"]
	if requestID == "" {
		t.Fatalf("missing requestId")
	}

	approve := requestJSON(t, h, "POST", "/api/admin/requests/"+requestID+"/approve", nil, map[string]string{"X-Admin-Token": "test-admin-token"})
	if approve.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", approve.Code, approve.Body.String())
	}

	firstGet := requestJSON(t, h, "GET", "/api/enroll/request/"+requestID, nil, nil)
	if firstGet.Code != http.StatusOK {
		t.Fatalf("first get status=%d body=%s", firstGet.Code, firstGet.Body.String())
	}
	var first map[string]any
	_ = json.Unmarshal(firstGet.Body.Bytes(), &first)
	if first["enrollmentToken"] == nil || first["enrollmentToken"] == "" {
		t.Fatalf("expected one-time enrollmentToken in first response")
	}

	secondGet := requestJSON(t, h, "GET", "/api/enroll/request/"+requestID, nil, nil)
	if secondGet.Code != http.StatusOK {
		t.Fatalf("second get status=%d body=%s", secondGet.Code, secondGet.Body.String())
	}
	var second map[string]any
	_ = json.Unmarshal(secondGet.Body.Bytes(), &second)
	if _, ok := second["enrollmentToken"]; ok {
		t.Fatalf("expected token to be hidden on second poll")
	}
}

func TestLoginBeginAndTokenEndpoints(t *testing.T) {
	app := newTestApp(t)
	h := app.routes()

	loginBegin := requestJSON(t, h, "POST", "/api/webauthn/login/begin", map[string]string{}, nil)
	if loginBegin.Code != http.StatusOK {
		t.Fatalf("login begin status=%d body=%s", loginBegin.Code, loginBegin.Body.String())
	}
	var beginPayload map[string]any
	_ = json.Unmarshal(loginBegin.Body.Bytes(), &beginPayload)
	if beginPayload["sessionId"] == nil || beginPayload["options"] == nil {
		t.Fatalf("expected sessionId and options in login begin response")
	}

	deviceID := []byte("device-123")
	if err := app.store.createDevice(Device{ID: deviceID, Label: "Tablet A", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("createDevice: %v", err)
	}
	accessToken := "access-abc"
	refreshToken := "refresh-abc"
	if err := app.store.createTokenPair(accessToken, refreshToken, deviceID, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatalf("createTokenPair: %v", err)
	}

	meReq := httptest.NewRequest("GET", "/api/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+accessToken)
	meRes := httptest.NewRecorder()
	h.ServeHTTP(meRes, meReq)
	if meRes.Code != http.StatusOK {
		t.Fatalf("/api/me status=%d body=%s", meRes.Code, meRes.Body.String())
	}

	logoutReq := httptest.NewRequest("POST", "/api/logout", bytes.NewReader([]byte(`{"refreshToken":"`+refreshToken+`"}`)))
	logoutReq.Header.Set("Content-Type", "application/json")
	logoutRes := httptest.NewRecorder()
	h.ServeHTTP(logoutRes, logoutReq)
	if logoutRes.Code != http.StatusOK {
		t.Fatalf("/api/logout status=%d body=%s", logoutRes.Code, logoutRes.Body.String())
	}

	meAfterLogout := httptest.NewRequest("GET", "/api/me", nil)
	meAfterLogout.Header.Set("Authorization", "Bearer "+accessToken)
	meAfterLogoutRes := httptest.NewRecorder()
	h.ServeHTTP(meAfterLogoutRes, meAfterLogout)
	if meAfterLogoutRes.Code != http.StatusOK {
		t.Fatalf("expected access token to stay valid, got %d", meAfterLogoutRes.Code)
	}
}

func TestAdminDeleteDevice(t *testing.T) {
	app := newTestApp(t)
	h := app.routes()
	deviceID := []byte("device-to-remove")
	if err := app.store.createDevice(Device{ID: deviceID, Label: "Old tablet", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("createDevice: %v", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(deviceID)
	del := requestJSON(t, h, "DELETE", "/api/admin/devices/"+encoded, nil, map[string]string{"X-Admin-Token": "test-admin-token"})
	if del.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", del.Code, del.Body.String())
	}
}

func TestAdminRevokeSessionsByDevice(t *testing.T) {
	app := newTestApp(t)
	h := app.routes()

	deviceID := []byte("device-revoke")
	if err := app.store.createDevice(Device{ID: deviceID, Label: "Tablet revoke", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("createDevice: %v", err)
	}
	accessToken := "access-revoke"
	refreshToken := "refresh-revoke"
	if err := app.store.createTokenPair(accessToken, refreshToken, deviceID, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatalf("createTokenPair: %v", err)
	}

	meReq := httptest.NewRequest("GET", "/api/me", nil)
	meReq.Header.Set("Authorization", "Bearer "+accessToken)
	meRes := httptest.NewRecorder()
	h.ServeHTTP(meRes, meReq)
	if meRes.Code != http.StatusOK {
		t.Fatalf("pre-revoke /api/me status=%d body=%s", meRes.Code, meRes.Body.String())
	}

	encodedDeviceID := base64.RawURLEncoding.EncodeToString(deviceID)
	revokeBody := map[string]any{"deviceId": encodedDeviceID}
	revokeReq := requestJSON(t, h, "POST", "/api/admin/sessions/revoke", revokeBody, map[string]string{"X-Admin-Token": "test-admin-token"})
	if revokeReq.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", revokeReq.Code, revokeReq.Body.String())
	}

	meAfter := httptest.NewRequest("GET", "/api/me", nil)
	meAfter.Header.Set("Authorization", "Bearer "+accessToken)
	meAfterRes := httptest.NewRecorder()
	h.ServeHTTP(meAfterRes, meAfter)
	if meAfterRes.Code != http.StatusUnauthorized {
		t.Fatalf("expected unauthorized after revoke, got=%d body=%s", meAfterRes.Code, meAfterRes.Body.String())
	}
}

func TestAdminResetAllDevices(t *testing.T) {
	app := newTestApp(t)
	h := app.routes()

	deviceID := []byte("device-reset-all")
	if err := app.store.createDevice(Device{ID: deviceID, Label: "Reset me", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("createDevice: %v", err)
	}
	accessToken := "access-reset-all"
	refreshToken := "refresh-reset-all"
	if err := app.store.createTokenPair(accessToken, refreshToken, deviceID, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatalf("createTokenPair: %v", err)
	}

	before := requestJSON(t, h, "GET", "/api/admin/devices", nil, map[string]string{"X-Admin-Token": "test-admin-token"})
	if before.Code != http.StatusOK {
		t.Fatalf("list before status=%d body=%s", before.Code, before.Body.String())
	}

	reset := requestJSON(t, h, "POST", "/api/admin/devices/reset-all", map[string]any{}, map[string]string{"X-Admin-Token": "test-admin-token"})
	if reset.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", reset.Code, reset.Body.String())
	}

	after := requestJSON(t, h, "GET", "/api/admin/devices", nil, map[string]string{"X-Admin-Token": "test-admin-token"})
	if after.Code != http.StatusOK {
		t.Fatalf("list after status=%d body=%s", after.Code, after.Body.String())
	}
	var devices []map[string]any
	if err := json.Unmarshal(after.Body.Bytes(), &devices); err != nil {
		t.Fatalf("unmarshal list after: %v", err)
	}
	if len(devices) != 0 {
		t.Fatalf("expected no devices after reset-all, got=%d", len(devices))
	}
}

func TestAdminResetAllDevicesDryRun(t *testing.T) {
	app := newTestApp(t)
	h := app.routes()

	deviceID := []byte("device-dry-run")
	if err := app.store.createDevice(Device{ID: deviceID, Label: "Dry run", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("createDevice: %v", err)
	}
	if err := app.store.createTokenPair("access-dry", "refresh-dry", deviceID, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)); err != nil {
		t.Fatalf("createTokenPair: %v", err)
	}

	req := requestJSON(t, h, "POST", "/api/admin/devices/reset-all?dryRun=true", map[string]any{}, map[string]string{"X-Admin-Token": "test-admin-token"})
	if req.Code != http.StatusOK {
		t.Fatalf("dryRun status=%d body=%s", req.Code, req.Body.String())
	}

	after := requestJSON(t, h, "GET", "/api/admin/devices", nil, map[string]string{"X-Admin-Token": "test-admin-token"})
	if after.Code != http.StatusOK {
		t.Fatalf("list after dryRun status=%d body=%s", after.Code, after.Body.String())
	}
	var devices []map[string]any
	if err := json.Unmarshal(after.Body.Bytes(), &devices); err != nil {
		t.Fatalf("unmarshal list after dryRun: %v", err)
	}
	if len(devices) != 1 {
		t.Fatalf("dryRun must not delete devices, got=%d", len(devices))
	}
}
