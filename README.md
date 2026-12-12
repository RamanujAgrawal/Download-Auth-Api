# Download Authorization API

A standalone FastAPI + SQLite backend prototype built for a simulated file-vault client (**VaultDrop Digital**) to enforce **default-deny download authorization**: every unauthorized, unauthenticated, revoked, expired, quarantined, or over-quota file request is rejected with a consistent error envelope and recorded in an audit trail.

---

## Live Public Deployment (No Login Required)

| Resource | Public URL |
|---|---|
| **Interactive Prototype Console** | https://download-auth-api.vercel.app |
| **OpenAPI / Swagger Documentation** | https://download-auth-api.vercel.app/docs |
| **Health Check Endpoint** | https://download-auth-api.vercel.app/health |
| **GitHub Repository** | https://github.com/RamanujAgrawal/Download-Auth-Api |

Open the **Interactive Prototype Console** directly in any browser (no login required) to test valid downloads, missing/tampered/expired tokens (`401`), quarantined/archived files (`403`), insufficient clearance/scope (`403`), suspended accounts (`403`), path-traversal inputs (`422`), `Idempotency-Key` replays (`200`), single-use grant redemption (`409` on replay), and the persisted SQLite audit trail.

---

## Key Capabilities

- **Bearer Token Authentication**: HMAC-SHA256 signed tokens (`AUTH_TOKEN_SECRET` via environment variables) validated in constant time.
- **Multi-Layer Policy Engine**: Validates user status, file existence and lifecycle (`active` vs `quarantined`/`archived`), token scopes & clearance level, per-file ACL entitlements (revocation & expiration), and per-user download quotas.
- **Signed, Single-Use Download Grants**: Issues short-lived HMAC-signed URLs (`DOWNLOAD_SIGNING_SECRET`), bound to the requesting `user_id`, redeemed atomically at most once.
- **Idempotency & Repeated Request Control**: Safe retry replay via `Idempotency-Key` without double-charging quota; `409 IDEMPOTENCY_CONFLICT` on key reuse with altered parameters; `429 DOWNLOAD_QUOTA_EXCEEDED` when distinct requests hit the user's cap.
- **Consistent Error Envelope & Audit Trail**: Every failure returns `{ "error": { "code", "message", "request_id", "details" } }` and logs `ALLOW`/`DENY` decisions to SQLite (`audit_logs`).
- **Interactive Prototype Console (`GET /`)**: Built-in sandbox UI backed by `POST /api/v1/demo/token` (restricted to fixed simulated personas; never exposes signing secrets).
- **No Secrets in Repository**: Secrets are loaded strictly from environment variables / local `.env` or Vercel encrypted Secrets (gitignored).

---

## Project Structure

```text
Download-Auth-Api/
├── api/
│   └── index.py           # Vercel Python serverless ASGI entrypoint
├── app/
│   ├── config.py          # Environment-based Settings (rejects missing/placeholder secrets)
│   ├── console.py         # Interactive HTML Prototype Console served at GET /
│   ├── database.py        # SQLite schema & deterministic simulated seed data (/tmp on Vercel)
│   ├── exceptions.py      # Standardized error envelope & global exception handlers
│   ├── main.py            # FastAPI routes, demo sandbox endpoint & X-Request-Id middleware
│   ├── schemas.py         # Strict Pydantic v2 request/response/error schemas
│   ├── security.py        # HMAC-SHA256 Bearer token & download signature helpers
│   └── service.py         # Core authorization, quota, idempotency & redemption logic
├── docs/
│   ├── API_CONTRACT.md            # Day 1 endpoint, schema & error specification
│   ├── IMPLEMENTATION_NOTES.md    # Approach, tools & key features summary
│   └── postman_collection.json    # Importable Postman collection
├── scripts/
│   ├── generate_token.py  # Local CLI helper to mint test Bearer tokens
│   └── seed_db.py         # Standalone SQLite schema & seed initializer
├── tests/
│   ├── conftest.py        # Isolated temp SQLite & ephemeral test secret fixtures
│   ├── test_auth_api.py   # End-to-end success, rejection, boundary, replay & console tests
│   └── test_security.py   # Token, signature & secret-validation unit tests
├── .env.example
├── .gitignore
├── requirements.txt       # Lean runtime dependencies (used by Vercel & production)
├── requirements-dev.txt   # Runtime + pytest, httpx, and tooling dependencies
├── vercel.json            # Vercel Python routing configuration
└── README.md
```

---

## Local Setup

### 1. Create Virtual Environment & Install Dependencies

```powershell
python -m venv .venv
.venv\Scripts\pip.exe install -r requirements-dev.txt
```

*(On Linux/macOS, use `.venv/bin/pip install -r requirements-dev.txt`. For production-only runtime packages, install `requirements.txt`.)*

### 2. Configure Environment Secrets

Copy `.env.example` to `.env` and replace the placeholder secrets with strong random values:

```powershell
Copy-Item .env.example .env
.venv\Scripts\python.exe -c "import secrets; print('AUTH_TOKEN_SECRET=' + secrets.token_hex(32)); print('DOWNLOAD_SIGNING_SECRET=' + secrets.token_hex(32))"
```

Paste those generated values into `.env`. Never commit `.env` to Git.

### 3. Start the API Server

```powershell
.venv\Scripts\uvicorn.exe app.main:app --reload
```

- Prototype Console: `http://127.0.0.1:8000/`
- Interactive OpenAPI Docs: `http://127.0.0.1:8000/docs`

---

## Running Automated Tests

```powershell
.venv\Scripts\pytest.exe -v
```

All **15** unit and integration tests run against isolated temporary SQLite databases and ephemeral runtime-generated secrets—no `.env` file is required to run the test suite.

---

## Deploying to Vercel

This repository is pre-configured for Vercel (`api/index.py`, `vercel.json`, lean `requirements.txt`, and automatic `/tmp/download_auth.db` SQLite initialization when `VERCEL=1`):

```powershell
vercel.cmd login
vercel.cmd link --yes --project download-auth-api
vercel.cmd env add AUTH_TOKEN_SECRET --environment production,preview --sensitive
vercel.cmd env add DOWNLOAD_SIGNING_SECRET --environment production,preview --sensitive
vercel.cmd env add ENABLE_DEMO_CONSOLE --environment production,preview --value true
vercel.cmd --prod --yes
```

---

## API Examples (`curl`)

You can run these examples against the live deployment (`https://download-auth-api.vercel.app`) or local server (`http://127.0.0.1:8000`).

### Option A: Mint Simulated Token via Sandbox Endpoint (Live or Local)

```bash
ALICE_TOKEN=$(curl -s -X POST https://download-auth-api.vercel.app/api/v1/demo/token \
  -H "Content-Type: application/json" \
  -d '{"persona":"alice"}' | python -c "import sys,json; print(json.load(sys.stdin)['token'])")

CAROL_TOKEN=$(curl -s -X POST https://download-auth-api.vercel.app/api/v1/demo/token \
  -H "Content-Type: application/json" \
  -d '{"persona":"carol"}' | python -c "import sys,json; print(json.load(sys.stdin)['token'])")
```

### Option B: Mint Simulated Token Locally via CLI

```powershell
$ALICE_TOKEN = .venv\Scripts\python.exe scripts/generate_token.py --user-id usr_alice --scopes "public:read,reports:read" --clearance 2
$CAROL_TOKEN = .venv\Scripts\python.exe scripts/generate_token.py --user-id usr_carol --scopes "executive:read,audit:read" --clearance 3
```

### 1. Valid Authorization & Redemption (`200 OK`)

```bash
curl -s -X POST https://download-auth-api.vercel.app/api/v1/downloads/authorize \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: demo-retry-0001" \
  -d '{"file_id":"file_q4_financials","purpose":"export"}'
```

Then redeem the returned `download_url`:

```bash
curl -s "https://download-auth-api.vercel.app<download_url>" \
  -H "Authorization: Bearer $ALICE_TOKEN"
```

### 2. Unauthorized / Missing Token (`401 UNAUTHORIZED`)

```bash
curl -s -X POST https://download-auth-api.vercel.app/api/v1/downloads/authorize \
  -H "Content-Type: application/json" \
  -d '{"file_id":"file_q4_financials"}'
```

### 3. Quarantined File Rejection (`403 FILE_NOT_AVAILABLE`)

```bash
curl -s -X POST https://download-auth-api.vercel.app/api/v1/downloads/authorize \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"file_id":"file_quarantined_dump"}'
```

### 4. Boundary / Invalid Input Rejection (`422 VALIDATION_ERROR`)

```bash
curl -s -X POST https://download-auth-api.vercel.app/api/v1/downloads/authorize \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"file_id":"../../etc/passwd"}'
```

### 5. Audit Trail Inspection (`GET /api/v1/audit-logs`)

```bash
curl -s "https://download-auth-api.vercel.app/api/v1/audit-logs?limit=10" \
  -H "Authorization: Bearer $CAROL_TOKEN"
```

---

## Simulated Dataset Reference

| User ID | Status | Clearance | Notes |
|---|---|---|---|
| `usr_alice` | `active` | `2` | Entitled to `file_q4_financials` (limit 2), `file_quarantined_dump`, `file_archived_2022` |
| `usr_bob` | `active` | `1` | Revoked entitlement on `file_q4_financials`; allowed on `file_public_handbook` |
| `usr_carol` | `active` | `3` | Entitled to `file_board_strategy` (limit 1); expired entitlement on `file_q4_financials` |
| `usr_dave_suspended` | `suspended` | `2` | Rejected on all file requests (`ACCOUNT_SUSPENDED`) |

---

## Documentation

- [API Contract (Day 1 Spec)](docs/API_CONTRACT.md)
- [Implementation Notes](docs/IMPLEMENTATION_NOTES.md)
- [Postman Collection](docs/postman_collection.json)
