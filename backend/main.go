package main

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"strings"

	"github.com/go-webauthn/webauthn/webauthn"
)

type App struct {
	cfg   Config
	store *Store
	web   *webauthn.WebAuthn
}

func main() {
	cfg := loadConfig()
	handler, err := newHandler(cfg)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("server on %s", cfg.Addr)
	log.Fatal(http.ListenAndServe(cfg.Addr, handler))
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/enroll/request", method("POST", a.handleCreateEnrollmentRequest))
	mux.HandleFunc("/api/enroll/request/", method("GET", a.handleGetEnrollmentRequest))

	mux.HandleFunc("/api/admin/requests", method("GET", a.requireAdmin(a.handleAdminListRequests)))
	mux.HandleFunc("/api/admin/requests/", a.adminRequestActionRouter())
	mux.HandleFunc("/api/admin/devices", method("GET", a.requireAdmin(a.handleAdminListDevices)))
	mux.HandleFunc("/api/admin/devices/", method("DELETE", a.requireAdmin(a.handleAdminDeleteDevice)))
	mux.HandleFunc("/api/admin/devices/reset-all", method("POST", a.requireAdmin(a.handleAdminResetAllDevices)))
	mux.HandleFunc("/api/admin/sessions/revoke", method("POST", a.requireAdmin(a.handleAdminRevokeSessions)))
	mux.HandleFunc("/api/admin/credentials/revoke", method("POST", a.requireAdmin(a.handleAdminRevokeCredential)))

	mux.HandleFunc("/api/webauthn/register/begin", method("POST", a.handleRegisterBegin))
	mux.HandleFunc("/api/webauthn/register/finish", method("POST", a.handleRegisterFinish))
	mux.HandleFunc("/api/webauthn/login/begin", method("POST", a.handleLoginBegin))
	mux.HandleFunc("/api/webauthn/login/finish", method("POST", a.handleLoginFinish))
	mux.HandleFunc("/api/token/refresh", method("POST", a.handleTokenRefresh))
	mux.HandleFunc("/api/me", method("GET", a.withAccessToken(a.handleMe)))
	mux.HandleFunc("/api/logout", method("POST", a.handleLogout))
	mux.HandleFunc("/internal/auth/check", method("GET", a.handleAuthCheck))

	return a.withCORS(a.withLogging(mux))
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (a *App) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		log.Printf("%s %s -> %d", r.Method, r.URL.Path, rec.status)
	})
}

func (a *App) adminRequestActionRouter() http.HandlerFunc {
	return a.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/approve"):
			a.handleAdminApproveRequest(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reject"):
			a.handleAdminRejectRequest(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func method(m string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != m {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		next(w, r)
	}
}

func (a *App) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", a.cfg.RPOrigin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-Admin-Token, Authorization")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func randomBytes(n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := rand.Read(buf)
	return buf, err
}

func randomHex(n int) (string, error) {
	b, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
