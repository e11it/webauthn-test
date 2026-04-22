package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const (
	webauthnPurposeRegister = "register"
	webauthnPurposeLogin    = "login"
	timeLayout              = time.RFC3339
)

func (a *App) handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollmentToken string `json:"enrollmentToken"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, "decode", http.StatusBadRequest, err)
		return
	}
	enroll, err := a.store.getEnrollmentByToken(req.EnrollmentToken)
	if err != nil {
		writeError(w, r, "enrollment-token", http.StatusForbidden, err)
		return
	}
	deviceID, err := randomBytes(64)
	if err != nil {
		writeError(w, r, "rand", http.StatusInternalServerError, err)
		return
	}
	device := Device{ID: deviceID, Label: enroll.Label, CreatedAt: time.Now()}
	if err := a.store.createDevice(device); err != nil {
		writeError(w, r, "create-device", http.StatusInternalServerError, err)
		return
	}
	if err := a.store.attachDeviceToEnrollment(enroll.ID, deviceID); err != nil {
		writeError(w, r, "attach-device", http.StatusInternalServerError, err)
		return
	}
	log.Printf("register/begin: enrollment=%s label=%q deviceId=%s", enroll.ID, enroll.Label, base64.RawURLEncoding.EncodeToString(deviceID))
	user := WebAuthnUser{
		ID:          deviceID,
		Name:        base64.RawURLEncoding.EncodeToString(deviceID),
		DisplayName: enroll.Label,
		Credentials: nil,
	}
	options, session, err := a.web.BeginRegistration(
		&user,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.Platform,
			ResidentKey:             protocol.ResidentKeyRequirementRequired,
			UserVerification:        protocol.VerificationRequired,
		}),
		webauthn.WithPublicKeyCredentialHints([]protocol.PublicKeyCredentialHints{
			protocol.PublicKeyCredentialHintClientDevice,
		}),
	)
	if err != nil {
		writeError(w, r, "begin-registration", http.StatusInternalServerError, err)
		return
	}
	sessionID, err := randomURLToken(24)
	if err != nil {
		writeError(w, r, "rand-session", http.StatusInternalServerError, err)
		return
	}
	if err := a.store.saveWebauthnSession(sessionID, webauthnPurposeRegister, deviceID, session); err != nil {
		writeError(w, r, "save-session", http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessionId": sessionID,
		"options":   options,
	})
}

func (a *App) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollmentToken     string `json:"enrollmentToken"`
		SessionID           string `json:"sessionId"`
		AttestationResponse any    `json:"attestationResponse"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, "decode", http.StatusBadRequest, err)
		return
	}
	enroll, err := a.store.getEnrollmentByToken(req.EnrollmentToken)
	if err != nil {
		writeError(w, r, "enrollment-token", http.StatusForbidden, err)
		return
	}
	session, deviceID, err := a.store.getWebauthnSession(req.SessionID, webauthnPurposeRegister)
	if err != nil {
		writeError(w, r, "get-session", http.StatusBadRequest, err)
		return
	}
	user, err := a.store.getUserByDeviceID(deviceID)
	if err != nil {
		writeError(w, r, "get-user", http.StatusInternalServerError, err)
		return
	}
	rawAttestation, err := json.Marshal(req.AttestationResponse)
	if err != nil {
		writeError(w, r, "marshal-attestation", http.StatusBadRequest, err)
		return
	}
	log.Printf("register/finish: enrollment=%s session=%s attestation_bytes=%d", enroll.ID, req.SessionID, len(rawAttestation))
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(rawAttestation))
	if err != nil {
		writeError(w, r, "parse-attestation", http.StatusBadRequest, err)
		return
	}
	credential, err := a.web.CreateCredential(user, *session, parsed)
	if err != nil {
		writeError(w, r, "create-credential", http.StatusBadRequest, err)
		return
	}
	if err := a.store.saveCredential(deviceID, *credential); err != nil {
		writeError(w, r, "save-credential", http.StatusInternalServerError, err)
		return
	}
	_ = a.store.deleteWebauthnSession(req.SessionID)
	_ = a.store.markEnrollmentCompleted(enroll.ID)
	log.Printf("register/finish OK: enrollment=%s credentialId=%s flags=BE:%v BS:%v UV:%v",
		enroll.ID,
		base64.RawURLEncoding.EncodeToString(credential.ID),
		credential.Flags.BackupEligible, credential.Flags.BackupState, credential.Flags.UserVerified)
	writeJSON(w, http.StatusNoContent, nil)
}

func (a *App) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	options, session, err := a.web.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithAssertionPublicKeyCredentialHints([]protocol.PublicKeyCredentialHints{
			protocol.PublicKeyCredentialHintClientDevice,
		}),
	)
	if err != nil {
		writeError(w, r, "begin-login", http.StatusInternalServerError, err)
		return
	}
	sessionID, err := randomURLToken(24)
	if err != nil {
		writeError(w, r, "rand-session", http.StatusInternalServerError, err)
		return
	}
	if err := a.store.saveWebauthnSession(sessionID, webauthnPurposeLogin, nil, session); err != nil {
		writeError(w, r, "save-session", http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sessionId": sessionID,
		"options":   options,
	})
}

func (a *App) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID         string `json:"sessionId"`
		AssertionResponse any    `json:"assertionResponse"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, "decode", http.StatusBadRequest, err)
		return
	}
	session, _, err := a.store.getWebauthnSession(req.SessionID, webauthnPurposeLogin)
	if err != nil {
		writeError(w, r, "get-session", http.StatusBadRequest, err)
		return
	}
	rawAssertion, err := json.Marshal(req.AssertionResponse)
	if err != nil {
		writeError(w, r, "marshal-assertion", http.StatusBadRequest, err)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(rawAssertion))
	if err != nil {
		writeError(w, r, "parse-assertion", http.StatusBadRequest, err)
		return
	}
	credential, err := a.web.ValidateDiscoverableLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		if len(userHandle) > 0 {
			return a.store.getUserByDeviceID(userHandle)
		}
		return a.store.getUserByCredentialID(rawID)
	}, *session, parsed)
	if err != nil {
		writeError(w, r, "validate-login", http.StatusUnauthorized, err)
		return
	}
	accessToken, err := randomURLToken(24)
	if err != nil {
		writeError(w, r, "rand-access-token", http.StatusInternalServerError, err)
		return
	}
	refreshToken, err := randomURLToken(32)
	if err != nil {
		writeError(w, r, "rand-refresh-token", http.StatusInternalServerError, err)
		return
	}
	user, err := a.store.getUserByCredentialID(credential.ID)
	if err != nil {
		writeError(w, r, "get-user", http.StatusInternalServerError, err)
		return
	}
	accessExp := time.Now().Add(time.Duration(a.cfg.AccessTTL) * time.Second)
	refreshExp := time.Now().Add(time.Duration(a.cfg.RefreshTTL) * time.Second)
	if err := a.store.createTokenPair(accessToken, refreshToken, user.WebAuthnID(), accessExp, refreshExp); err != nil {
		writeError(w, r, "create-token-pair", http.StatusInternalServerError, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "gateway_access",
		Value:    accessToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   false,
		MaxAge:   a.cfg.AccessTTL,
	})
	_ = a.store.deleteWebauthnSession(req.SessionID)
	writeJSON(w, http.StatusOK, map[string]any{
		"deviceLabel":           user.WebAuthnDisplayName(),
		"accessToken":           accessToken,
		"accessTokenExpiresAt":  accessExp.Format(timeLayout),
		"refreshToken":          refreshToken,
		"refreshTokenExpiresAt": refreshExp.Format(timeLayout),
	})
}

func (a *App) handleTokenRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refreshToken"`
	}
	if err := decodeJSON(r, &req); err != nil || req.RefreshToken == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid refresh token"})
		return
	}
	newAccessToken, err := randomURLToken(24)
	if err != nil {
		writeError(w, r, "rand-access-token", http.StatusInternalServerError, err)
		return
	}
	newRefreshToken, err := randomURLToken(32)
	if err != nil {
		writeError(w, r, "rand-refresh-token", http.StatusInternalServerError, err)
		return
	}
	accessExp := time.Now().Add(time.Duration(a.cfg.AccessTTL) * time.Second)
	refreshExp := time.Now().Add(time.Duration(a.cfg.RefreshTTL) * time.Second)
	if _, err := a.store.rotateRefreshToken(req.RefreshToken, newRefreshToken, newAccessToken, accessExp, refreshExp); err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Authentication failed"})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "gateway_access",
		Value:    newAccessToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   false,
		MaxAge:   a.cfg.AccessTTL,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"accessToken":           newAccessToken,
		"accessTokenExpiresAt":  accessExp.Format(timeLayout),
		"refreshToken":          newRefreshToken,
		"refreshTokenExpiresAt": refreshExp.Format(timeLayout),
	})
}
