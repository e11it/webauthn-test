package main

import (
	"database/sql"
	"encoding/base64"
	"net/http"
	"strings"
)

func (a *App) withAccessToken(next func(http.ResponseWriter, *http.Request, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, err := bearerTokenFromRequest(r)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		deviceID, err := a.store.getDeviceByAccessToken(token)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r, deviceID)
	}
}

func (a *App) handleMe(w http.ResponseWriter, r *http.Request, deviceID []byte) {
	user, err := a.store.getUserByDeviceID(deviceID)
	if err != nil {
		if err == sql.ErrNoRows {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"deviceId": base64.RawURLEncoding.EncodeToString(user.ID),
		"label":    user.DisplayName,
	})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refreshToken"`
	}
	_ = decodeJSON(r, &req)
	if req.RefreshToken != "" {
		_ = a.store.revokeRefreshToken(req.RefreshToken)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "gateway_access",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleAuthCheck(w http.ResponseWriter, r *http.Request) {
	token, err := bearerTokenFromRequest(r)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	deviceID, err := a.store.getDeviceByAccessToken(token)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	user, err := a.store.getUserByDeviceID(deviceID)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("X-Device-Label", user.DisplayName)
	w.WriteHeader(http.StatusOK)
}

func bearerTokenFromRequest(r *http.Request) (string, error) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:]), nil
	}
	if c, err := r.Cookie("gateway_access"); err == nil && strings.TrimSpace(c.Value) != "" {
		return c.Value, nil
	}
	return "", sql.ErrNoRows
}
