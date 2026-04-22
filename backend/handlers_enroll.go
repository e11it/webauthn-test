package main

import (
	"database/sql"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

func (a *App) handleCreateEnrollmentRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Label string `json:"label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	req.Label = strings.TrimSpace(req.Label)
	if req.Label == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label is required"})
		return
	}
	id := uuid.NewString()
	if err := a.store.createEnrollmentRequest(id, req.Label); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"requestId": id})
}

func (a *App) handleGetEnrollmentRequest(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/enroll/request/")
	item, err := a.store.getEnrollmentRequest(id)
	if err != nil {
		if err == sql.ErrNoRows {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	resp := map[string]any{
		"id":     item.ID,
		"label":  item.Label,
		"status": item.Status,
	}
	if item.TokenExpiresAt != nil {
		resp["tokenExpiresAt"] = item.TokenExpiresAt.UTC().Format(timeLayout)
	}
	if item.Status == EnrollmentApproved && item.EnrollmentToken != "" && item.TokenShownAt == nil {
		resp["enrollmentToken"] = item.EnrollmentToken
		_ = a.store.markTokenShown(item.ID)
	}
	writeJSON(w, http.StatusOK, resp)
}
