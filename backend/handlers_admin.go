package main

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"strings"
	"time"
)

func (a *App) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Admin-Token") != a.cfg.AdminToken {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid admin token"})
			return
		}
		next(w, r)
	}
}

func (a *App) handleAdminListRequests(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	items, err := a.store.listEnrollmentRequests(status)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, items)
}

func (a *App) handleAdminApproveRequest(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/admin/requests/"), "/approve")
	token, err := randomURLToken(32)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if err := a.store.approveEnrollmentRequest(id, token, 15*time.Minute); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	item, err := a.store.getEnrollmentRequest(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if item.TokenExpiresAt == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "request not pending"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enrollmentToken": token,
		"expiresAt":       item.TokenExpiresAt.UTC().Format(timeLayout),
	})
}

func (a *App) handleAdminRejectRequest(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/admin/requests/"), "/reject")
	if err := a.store.rejectEnrollmentRequest(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleAdminListDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := a.store.listDevices()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	type resp struct {
		ID        string    `json:"id"`
		Label     string    `json:"label"`
		CreatedAt time.Time `json:"createdAt"`
	}
	out := make([]resp, 0, len(devices))
	for _, d := range devices {
		out = append(out, resp{
			ID:        base64.RawURLEncoding.EncodeToString(d.ID),
			Label:     d.Label,
			CreatedAt: d.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *App) handleAdminDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/admin/devices/")
	deviceID, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device id"})
		return
	}
	if err := a.store.deleteDevice(deviceID); err != nil && err != sql.ErrNoRows {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleAdminResetAllDevices(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("dryRun") == "true" {
		stats, err := a.store.resetAllDevicesStats()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"dryRun": true,
			"willDelete": map[string]int64{
				"devices":      stats["devices"],
				"credentials":  stats["credentials"],
				"accessTokens": stats["accessTokens"],
				"appSessions":  stats["legacyCookieSessions"],
			},
			"willRevoke": map[string]int64{
				"activeRefreshTokens": stats["activeRefreshTokens"],
			},
		})
		return
	}

	if err := a.store.resetAllDevices(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleAdminRevokeSessions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID  string `json:"deviceId"`
		RevokeAll bool   `json:"revokeAll"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}

	switch {
	case req.RevokeAll:
		if err := a.store.revokeAllSessions(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	case req.DeviceID != "":
		deviceID, err := base64.RawURLEncoding.DecodeString(req.DeviceID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device id"})
			return
		}
		if err := a.store.revokeSessionsByDevice(deviceID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "deviceId or revokeAll required"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleAdminRevokeCredential(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CredentialID string `json:"credentialId"`
		DeviceID     string `json:"deviceId"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if req.CredentialID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "credentialId required"})
		return
	}
	credentialID, err := base64.RawURLEncoding.DecodeString(req.CredentialID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid credential id"})
		return
	}
	if err := a.store.deleteCredentialByID(credentialID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if req.DeviceID != "" {
		deviceID, err := base64.RawURLEncoding.DecodeString(req.DeviceID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device id"})
			return
		}
		if err := a.store.revokeSessionsByDevice(deviceID); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
