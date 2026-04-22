# WebAuthn auth gateway prototype

Prototype with manual admin approval and gateway-style protection: tablets request enrollment, admin approves/rejects via API, approved tablet registers a platform passkey, and then signs in via access/refresh tokens. `nginx` uses `auth_request` to protect a modeled static upstream app.

## Stack

- Backend: Go, `github.com/go-webauthn/webauthn`, SQLite (`modernc.org/sqlite`)
- Frontend: React + Vite + `@simplewebauthn/browser`

## Run

1. Copy env values:

```bash
cp .env.example .env
```

2. Start all services:

```bash
docker compose up --build
```

Open [http://localhost:8080](http://localhost:8080).

## Quick commands

```bash
make deps
make backend-run
make frontend-run
make test
make compose-up
make compose-down
```

## Docker Compose

```bash
docker compose up --build
```

- Gateway (frontend + protected app): [http://localhost:8080](http://localhost:8080)

## Admin flow (curl)

```bash
# 1) Tablet creates request
curl -X POST http://localhost:8080/api/enroll/request \
  -H 'Content-Type: application/json' \
  -d '{"label":"Reception iPad"}'

# 2) Admin lists pending requests
curl -H 'X-Admin-Token: dev-admin-token' \
  'http://localhost:8080/api/admin/requests?status=pending'

# 3) Admin approves one request
curl -X POST \
  -H 'X-Admin-Token: dev-admin-token' \
  http://localhost:8080/api/admin/requests/<request_id>/approve

# 4) Admin can reject instead
curl -X POST \
  -H 'X-Admin-Token: dev-admin-token' \
  http://localhost:8080/api/admin/requests/<request_id>/reject

# 5) List registered devices
curl -H 'X-Admin-Token: dev-admin-token' \
  http://localhost:8080/api/admin/devices

# 6) Revoke device
curl -X DELETE \
  -H 'X-Admin-Token: dev-admin-token' \
  http://localhost:8080/api/admin/devices/<base64url_device_id>

# 7) Force logout one device (revoke all its sessions/tokens)
curl -X POST \
  -H 'X-Admin-Token: dev-admin-token' \
  -H 'Content-Type: application/json' \
  -d '{"deviceId":"<base64url_device_id>"}' \
  http://localhost:8080/api/admin/sessions/revoke

# 8) Force logout everyone
curl -X POST \
  -H 'X-Admin-Token: dev-admin-token' \
  -H 'Content-Type: application/json' \
  -d '{"revokeAll":true}' \
  http://localhost:8080/api/admin/sessions/revoke

# 9) Revoke one passkey credential (optional device logout at once)
curl -X POST \
  -H 'X-Admin-Token: dev-admin-token' \
  -H 'Content-Type: application/json' \
  -d '{"credentialId":"<base64url_credential_id>","deviceId":"<base64url_device_id>"}' \
  http://localhost:8080/api/admin/credentials/revoke

# 10) Fast full reset (delete all devices + credentials + active sessions)
curl -X POST \
  -H 'X-Admin-Token: dev-admin-token' \
  http://localhost:8080/api/admin/devices/reset-all

# 11) Dry run full reset (show impact only, no deletion)
curl -X POST \
  -H 'X-Admin-Token: dev-admin-token' \
  http://localhost:8080/api/admin/devices/reset-all?dryRun=true
```

## Public API

- `POST /api/enroll/request` -> create enrollment request
- `GET /api/enroll/request/:id` -> poll status and one-time `enrollmentToken` after approval
- `POST /api/webauthn/register/begin`
- `POST /api/webauthn/register/finish`
- `POST /api/webauthn/login/begin`
- `POST /api/webauthn/login/finish`
- `POST /api/token/refresh`
- `GET /api/me`
- `POST /api/logout`
- `POST /api/admin/sessions/revoke` (admin)
- `POST /api/admin/credentials/revoke` (admin)
- `POST /api/admin/devices/reset-all` (admin, supports `?dryRun=true`)
- `GET /internal/auth/check` (called by nginx `auth_request`)

## Gateway behavior

- `/` serves the frontend auth UI.
- `/api/*` proxies to Go backend.
- `/app/*` serves a static modeled upstream app protected by `auth_request`.
- `/api/me` uses `Authorization: Bearer <accessToken>` with fallback to `gateway_access` cookie.
- Frontend retries once on `401` via `/api/token/refresh`.

## Prototype limits

- Dev setup is `localhost` origin. Real tablets require HTTPS and real `RP_ID`/`RP_ORIGIN`.
- `ADMIN_TOKEN` is static and only for prototype.
- No audit log and no rate limit.

## Tests

- Backend integration tests: `cd backend && go test ./...`
- Covered flows: enrollment request + admin approval + one-time token behavior, login-begin response shape, access token `/api/me`, token logout revocation path, admin device delete endpoint.

