package main

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

func newStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS enrollment_requests (
			id TEXT PRIMARY KEY,
			label TEXT NOT NULL,
			status TEXT NOT NULL,
			enrollment_token TEXT,
			token_expires_at INTEGER,
			token_shown_at INTEGER,
			device_id BLOB,
			created_at INTEGER NOT NULL,
			approved_at INTEGER
		);`,
		`CREATE TABLE IF NOT EXISTS devices (
			id BLOB PRIMARY KEY,
			label TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS credentials (
			id BLOB PRIMARY KEY,
			device_id BLOB NOT NULL,
			public_key BLOB NOT NULL,
			attestation_type TEXT NOT NULL,
			transports TEXT,
			flags INTEGER NOT NULL,
			sign_count INTEGER NOT NULL,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS webauthn_sessions (
			id TEXT PRIMARY KEY,
			purpose TEXT NOT NULL,
			data BLOB NOT NULL,
			device_id BLOB,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS app_sessions (
			id TEXT PRIMARY KEY,
			device_id BLOB NOT NULL,
			expires_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS auth_refresh_tokens (
			id TEXT PRIMARY KEY,
			device_id BLOB NOT NULL,
			expires_at INTEGER NOT NULL,
			revoked_at INTEGER,
			replaced_by TEXT,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS auth_access_tokens (
			id TEXT PRIMARY KEY,
			device_id BLOB NOT NULL,
			refresh_token_id TEXT NOT NULL,
			expires_at INTEGER NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func nowUnix() int64 { return time.Now().Unix() }

func (s *Store) createEnrollmentRequest(id, label string) error {
	_, err := s.db.Exec(`INSERT INTO enrollment_requests(id,label,status,created_at) VALUES(?,?,?,?)`,
		id, label, string(EnrollmentPending), nowUnix(),
	)
	return err
}

func (s *Store) getEnrollmentRequest(id string) (*EnrollmentRequest, error) {
	var (
		rowID, label, status, token string
		tokenExp, tokenShown        sql.NullInt64
		createdAt                   int64
		approvedAt                  sql.NullInt64
		deviceID                    []byte
	)
	err := s.db.QueryRow(`SELECT id,label,status,COALESCE(enrollment_token,''),token_expires_at,token_shown_at,device_id,created_at,approved_at FROM enrollment_requests WHERE id=?`, id).
		Scan(&rowID, &label, &status, &token, &tokenExp, &tokenShown, &deviceID, &createdAt, &approvedAt)
	if err != nil {
		return nil, err
	}
	req := &EnrollmentRequest{
		ID:              rowID,
		Label:           label,
		Status:          EnrollmentStatus(status),
		EnrollmentToken: token,
		DeviceID:        deviceID,
		CreatedAt:       time.Unix(createdAt, 0),
	}
	if tokenExp.Valid {
		t := time.Unix(tokenExp.Int64, 0)
		req.TokenExpiresAt = &t
	}
	if tokenShown.Valid {
		t := time.Unix(tokenShown.Int64, 0)
		req.TokenShownAt = &t
	}
	if approvedAt.Valid {
		t := time.Unix(approvedAt.Int64, 0)
		req.ApprovedAt = &t
	}
	return req, nil
}

func (s *Store) listEnrollmentRequests(status string) ([]EnrollmentRequest, error) {
	query := `SELECT id,label,status,COALESCE(enrollment_token,''),token_expires_at,token_shown_at,device_id,created_at,approved_at FROM enrollment_requests`
	var args []any
	if status != "" && status != "all" {
		query += ` WHERE status=?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentRequest
	for rows.Next() {
		var (
			rowID, label, st, token string
			tokenExp, tokenShown    sql.NullInt64
			createdAt               int64
			approvedAt              sql.NullInt64
			deviceID                []byte
		)
		if err := rows.Scan(&rowID, &label, &st, &token, &tokenExp, &tokenShown, &deviceID, &createdAt, &approvedAt); err != nil {
			return nil, err
		}
		req := EnrollmentRequest{
			ID:              rowID,
			Label:           label,
			Status:          EnrollmentStatus(st),
			EnrollmentToken: token,
			DeviceID:        deviceID,
			CreatedAt:       time.Unix(createdAt, 0),
		}
		if tokenExp.Valid {
			t := time.Unix(tokenExp.Int64, 0)
			req.TokenExpiresAt = &t
		}
		if tokenShown.Valid {
			t := time.Unix(tokenShown.Int64, 0)
			req.TokenShownAt = &t
		}
		if approvedAt.Valid {
			t := time.Unix(approvedAt.Int64, 0)
			req.ApprovedAt = &t
		}
		out = append(out, req)
	}
	return out, rows.Err()
}

func (s *Store) approveEnrollmentRequest(id, token string, ttl time.Duration) error {
	expires := time.Now().Add(ttl).Unix()
	_, err := s.db.Exec(`UPDATE enrollment_requests SET status=?, enrollment_token=?, token_expires_at=?, approved_at=? WHERE id=? AND status=?`,
		string(EnrollmentApproved), token, expires, nowUnix(), id, string(EnrollmentPending))
	return err
}

func (s *Store) rejectEnrollmentRequest(id string) error {
	_, err := s.db.Exec(`UPDATE enrollment_requests SET status=? WHERE id=? AND status=?`,
		string(EnrollmentRejected), id, string(EnrollmentPending))
	return err
}

func (s *Store) markTokenShown(id string) error {
	_, err := s.db.Exec(`UPDATE enrollment_requests SET token_shown_at=? WHERE id=?`, nowUnix(), id)
	return err
}

func (s *Store) getEnrollmentByToken(token string) (*EnrollmentRequest, error) {
	req, err := s.getEnrollmentByTokenRaw(token)
	if err != nil {
		return nil, err
	}
	if req.TokenExpiresAt == nil || req.TokenExpiresAt.Before(time.Now()) {
		return nil, errors.New("token expired")
	}
	if req.Status != EnrollmentApproved {
		return nil, errors.New("request not approved")
	}
	return req, nil
}

func (s *Store) getEnrollmentByTokenRaw(token string) (*EnrollmentRequest, error) {
	var (
		id, label, status, tk string
		tokenExp              sql.NullInt64
		tokenShown            sql.NullInt64
		deviceID              []byte
		createdAt             int64
		approvedAt            sql.NullInt64
	)
	err := s.db.QueryRow(`SELECT id,label,status,enrollment_token,token_expires_at,token_shown_at,device_id,created_at,approved_at FROM enrollment_requests WHERE enrollment_token=?`, token).
		Scan(&id, &label, &status, &tk, &tokenExp, &tokenShown, &deviceID, &createdAt, &approvedAt)
	if err != nil {
		return nil, err
	}
	req := &EnrollmentRequest{
		ID:              id,
		Label:           label,
		Status:          EnrollmentStatus(status),
		EnrollmentToken: tk,
		DeviceID:        deviceID,
		CreatedAt:       time.Unix(createdAt, 0),
	}
	if tokenExp.Valid {
		t := time.Unix(tokenExp.Int64, 0)
		req.TokenExpiresAt = &t
	}
	if tokenShown.Valid {
		t := time.Unix(tokenShown.Int64, 0)
		req.TokenShownAt = &t
	}
	if approvedAt.Valid {
		t := time.Unix(approvedAt.Int64, 0)
		req.ApprovedAt = &t
	}
	return req, nil
}

func (s *Store) attachDeviceToEnrollment(id string, deviceID []byte) error {
	_, err := s.db.Exec(`UPDATE enrollment_requests SET device_id=? WHERE id=?`, deviceID, id)
	return err
}

func (s *Store) markEnrollmentCompleted(id string) error {
	_, err := s.db.Exec(`UPDATE enrollment_requests SET status=?, enrollment_token=NULL, token_expires_at=NULL WHERE id=?`,
		string(EnrollmentCompleted), id)
	return err
}

func (s *Store) createDevice(d Device) error {
	_, err := s.db.Exec(`INSERT INTO devices(id,label,created_at) VALUES(?,?,?)`, d.ID, d.Label, d.CreatedAt.Unix())
	return err
}

func (s *Store) listDevices() ([]Device, error) {
	rows, err := s.db.Query(`SELECT id,label,created_at FROM devices ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		var created int64
		if err := rows.Scan(&d.ID, &d.Label, &created); err != nil {
			return nil, err
		}
		d.CreatedAt = time.Unix(created, 0)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) deleteDevice(deviceID []byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM credentials WHERE device_id=?`, deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM app_sessions WHERE device_id=?`, deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM devices WHERE id=?`, deviceID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) saveCredential(deviceID []byte, cred webauthn.Credential) error {
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO credentials(id,device_id,public_key,attestation_type,transports,flags,sign_count,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		cred.ID,
		deviceID,
		cred.PublicKey,
		cred.AttestationType,
		strings.Join(transports, ","),
		cred.Flags.ProtocolValue(),
		cred.Authenticator.SignCount,
		nowUnix(),
	)
	return err
}

func (s *Store) getUserByDeviceID(deviceID []byte) (*WebAuthnUser, error) {
	var label string
	if err := s.db.QueryRow(`SELECT label FROM devices WHERE id=?`, deviceID).Scan(&label); err != nil {
		return nil, err
	}
	creds, err := s.getCredentialsByDeviceID(deviceID)
	if err != nil {
		return nil, err
	}
	return &WebAuthnUser{
		ID:          deviceID,
		Name:        base64.RawURLEncoding.EncodeToString(deviceID),
		DisplayName: label,
		Credentials: creds,
	}, nil
}

func (s *Store) getCredentialsByDeviceID(deviceID []byte) ([]webauthn.Credential, error) {
	rows, err := s.db.Query(`SELECT id,public_key,attestation_type,transports,flags,sign_count FROM credentials WHERE device_id=?`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var creds []webauthn.Credential
	for rows.Next() {
		var (
			id, pub []byte
			at      string
			trRaw   string
			flags   uint8
			sign    uint32
		)
		if err := rows.Scan(&id, &pub, &at, &trRaw, &flags, &sign); err != nil {
			return nil, err
		}
		var transports []protocolAuthenticatorTransport
		for _, t := range strings.Split(strings.TrimSpace(trRaw), ",") {
			if t == "" {
				continue
			}
			transports = append(transports, protocolAuthenticatorTransport(t))
		}
		cred := webauthn.Credential{
			ID:              id,
			PublicKey:       pub,
			AttestationType: at,
			Transport:       toProtocolTransports(transports),
			Flags:           webauthn.NewCredentialFlags(protocol.AuthenticatorFlags(flags)),
		}
		cred.Authenticator.SignCount = sign
		creds = append(creds, cred)
	}
	return creds, rows.Err()
}

type protocolAuthenticatorTransport string

func toProtocolTransports(in []protocolAuthenticatorTransport) []protocol.AuthenticatorTransport {
	out := make([]protocol.AuthenticatorTransport, 0, len(in))
	for _, t := range in {
		out = append(out, protocol.AuthenticatorTransport(t))
	}
	return out
}

func (s *Store) getUserByCredentialID(credentialID []byte) (*WebAuthnUser, error) {
	var deviceID []byte
	if err := s.db.QueryRow(`SELECT device_id FROM credentials WHERE id=?`, credentialID).Scan(&deviceID); err != nil {
		return nil, err
	}
	return s.getUserByDeviceID(deviceID)
}

func (s *Store) saveWebauthnSession(id, purpose string, deviceID []byte, data *webauthn.SessionData) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR REPLACE INTO webauthn_sessions(id,purpose,data,device_id,created_at) VALUES(?,?,?,?,?)`,
		id, purpose, raw, deviceID, nowUnix())
	return err
}

func (s *Store) getWebauthnSession(id, purpose string) (*webauthn.SessionData, []byte, error) {
	var raw []byte
	var deviceID []byte
	if err := s.db.QueryRow(`SELECT data,device_id FROM webauthn_sessions WHERE id=? AND purpose=?`, id, purpose).Scan(&raw, &deviceID); err != nil {
		return nil, nil, err
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(raw, &session); err != nil {
		return nil, nil, err
	}
	return &session, deviceID, nil
}

func (s *Store) deleteWebauthnSession(id string) error {
	_, err := s.db.Exec(`DELETE FROM webauthn_sessions WHERE id=?`, id)
	return err
}

func (s *Store) createAppSession(id string, deviceID []byte, expiresAt time.Time) error {
	_, err := s.db.Exec(`INSERT INTO app_sessions(id,device_id,expires_at) VALUES(?,?,?)`, id, deviceID, expiresAt.Unix())
	return err
}

func (s *Store) getAppSession(id string) ([]byte, error) {
	var deviceID []byte
	var exp int64
	if err := s.db.QueryRow(`SELECT device_id,expires_at FROM app_sessions WHERE id=?`, id).Scan(&deviceID, &exp); err != nil {
		return nil, err
	}
	if exp < nowUnix() {
		_, _ = s.db.Exec(`DELETE FROM app_sessions WHERE id=?`, id)
		return nil, errors.New("session expired")
	}
	return deviceID, nil
}

func (s *Store) deleteAppSession(id string) error {
	_, err := s.db.Exec(`DELETE FROM app_sessions WHERE id=?`, id)
	return err
}

func (s *Store) createTokenPair(accessToken, refreshToken string, deviceID []byte, accessExp, refreshExp time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(
		`INSERT INTO auth_refresh_tokens(id,device_id,expires_at,created_at) VALUES(?,?,?,?)`,
		refreshToken, deviceID, refreshExp.Unix(), nowUnix(),
	); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO auth_access_tokens(id,device_id,refresh_token_id,expires_at) VALUES(?,?,?,?)`,
		accessToken, deviceID, refreshToken, accessExp.Unix(),
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) rotateRefreshToken(oldRefreshToken, newRefreshToken, newAccessToken string, accessExp, refreshExp time.Time) ([]byte, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var (
		deviceID   []byte
		expiresAt  int64
		revokedAt  sql.NullInt64
		replacedBy sql.NullString
	)
	if err := tx.QueryRow(
		`SELECT device_id,expires_at,revoked_at,replaced_by FROM auth_refresh_tokens WHERE id=?`,
		oldRefreshToken,
	).Scan(&deviceID, &expiresAt, &revokedAt, &replacedBy); err != nil {
		return nil, err
	}
	if revokedAt.Valid || replacedBy.Valid || expiresAt < nowUnix() {
		return nil, errors.New("refresh token expired")
	}
	if _, err := tx.Exec(
		`UPDATE auth_refresh_tokens SET revoked_at=?, replaced_by=? WHERE id=?`,
		nowUnix(), newRefreshToken, oldRefreshToken,
	); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(
		`INSERT INTO auth_refresh_tokens(id,device_id,expires_at,created_at) VALUES(?,?,?,?)`,
		newRefreshToken, deviceID, refreshExp.Unix(), nowUnix(),
	); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM auth_access_tokens WHERE refresh_token_id=?`, oldRefreshToken); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(
		`INSERT INTO auth_access_tokens(id,device_id,refresh_token_id,expires_at) VALUES(?,?,?,?)`,
		newAccessToken, deviceID, newRefreshToken, accessExp.Unix(),
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return deviceID, nil
}

func (s *Store) getDeviceByAccessToken(accessToken string) ([]byte, error) {
	var deviceID []byte
	var expiresAt int64
	if err := s.db.QueryRow(
		`SELECT device_id,expires_at FROM auth_access_tokens WHERE id=?`,
		accessToken,
	).Scan(&deviceID, &expiresAt); err != nil {
		return nil, err
	}
	if expiresAt < nowUnix() {
		_, _ = s.db.Exec(`DELETE FROM auth_access_tokens WHERE id=?`, accessToken)
		return nil, errors.New("access token expired")
	}
	return deviceID, nil
}

func (s *Store) revokeRefreshToken(refreshToken string) error {
	_, err := s.db.Exec(`UPDATE auth_refresh_tokens SET revoked_at=? WHERE id=?`, nowUnix(), refreshToken)
	return err
}

func (s *Store) revokeSessionsByDevice(deviceID []byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM auth_access_tokens WHERE device_id=?`, deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE auth_refresh_tokens SET revoked_at=? WHERE device_id=? AND revoked_at IS NULL`, nowUnix(), deviceID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM app_sessions WHERE device_id=?`, deviceID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) revokeAllSessions() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM auth_access_tokens`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE auth_refresh_tokens SET revoked_at=? WHERE revoked_at IS NULL`, nowUnix()); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM app_sessions`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) deleteCredentialByID(credentialID []byte) error {
	_, err := s.db.Exec(`DELETE FROM credentials WHERE id=?`, credentialID)
	return err
}

func (s *Store) resetAllDevices() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`DELETE FROM auth_access_tokens`); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE auth_refresh_tokens SET revoked_at=? WHERE revoked_at IS NULL`, nowUnix()); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM app_sessions`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM credentials`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM devices`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) resetAllDevicesStats() (map[string]int64, error) {
	count := func(query string) (int64, error) {
		var n int64
		if err := s.db.QueryRow(query).Scan(&n); err != nil {
			return 0, err
		}
		return n, nil
	}

	devices, err := count(`SELECT COUNT(*) FROM devices`)
	if err != nil {
		return nil, err
	}
	credentials, err := count(`SELECT COUNT(*) FROM credentials`)
	if err != nil {
		return nil, err
	}
	accessTokens, err := count(`SELECT COUNT(*) FROM auth_access_tokens`)
	if err != nil {
		return nil, err
	}
	refreshTokens, err := count(`SELECT COUNT(*) FROM auth_refresh_tokens WHERE revoked_at IS NULL`)
	if err != nil {
		return nil, err
	}
	appSessions, err := count(`SELECT COUNT(*) FROM app_sessions`)
	if err != nil {
		return nil, err
	}

	return map[string]int64{
		"devices":              devices,
		"credentials":          credentials,
		"accessTokens":         accessTokens,
		"activeRefreshTokens":  refreshTokens,
		"legacyCookieSessions": appSessions,
	}, nil
}
