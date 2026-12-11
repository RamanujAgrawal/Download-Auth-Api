# Download Authorization API

A standalone FastAPI + SQLite backend prototype built for a simulated file-vault client (**VaultDrop Digital**) to enforce **default-deny download authorization**: every unauthorized, unauthenticated, revoked, expired, quarantined, or over-quota file request is rejected with a consistent error envelope and recorded in an audit trail.

---

## Key Capabilities

- **Bearer Token Authentication**: HMAC-SHA256 signed tokens (`AUTH_TOKEN_SECRET` via environment variables) validated in constant time.
- **Multi-Layer Policy Engine**: Validates user status, file existence and lifecycle (`active` vs `quarantined`/`archived`), token scopes & clearance level, per-file ACL entitlements (revocation & expiration), and per-user download quotas.
- **Signed, Single-Use Download Grants**: Issues short-lived HMAC-signed URLs (`DOWNLOAD_SIGNING_SECRET`), bound to the requesting `user_id`, redeemed atomically at most once.
- **Idempotency & Repeated Request Control**: Safe retry replay via `Idempotency-Key` without double-charging quota; `409 IDEMPOTENCY_CONFLICT` on key reuse with altered parameters; `429 DOWNLOAD_QUOTA_EXCEEDED` when distinct requests hit the user's cap.
- **Consistent Error Envelope & Audit Trail**: Every failure returns `{ "error": { "code", "message", "request_id", "details" } }` and logs `ALLOW`/`DENY` decisions to SQLite (`audit_logs`).
- **No Secrets in Repository**: Secrets are loaded strictly from environment variables / local `.env` (gitignored).

---

## Project Structure

```text
Download-Auth-Api/
├── app/
│   ├── config.py          # Environment-based Settings (rejects missing/placeholder secrets)
│   ├── database.py        # SQLite schema & deterministic simulated seed data
│   ├── exceptions.py      # Standardized error envelope & global exception handlers
│   ├── main.py            # FastAPI routes & X-Request-Id middleware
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
│   ├── test_auth_api.py   # End-to-end success, rejection, boundary & replay tests
│   └── test_security.py   # Token, signature & secret-validation unit tests
├── Download_Authorization_API_Presentation.pptx
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

---

## Local Setup

### 1. Create Virtual Environment & Install Dependencies

```powershell
python -m venv .venv
.venv\Scripts\pip.exe install -r requirements.txt
```

*(On Linux/macOS, use `.venv/bin/pip install -r requirements.txt`.)*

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

Interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`.

---

## Running Automated Tests

```powershell
.venv\Scripts\pytest.exe -v
```

Tests run against isolated temporary SQLite databases and ephemeral runtime-generated secrets—no `.env` file is required to run the test suite.

---

## API Examples (`curl`)

### Generate Simulated Bearer Tokens

```powershell
$ALICE_TOKEN = .venv\Scripts\python.exe scripts/generate_token.py --user-id usr_alice --scopes "public:read,reports:read" --clearance 2
$CAROL_TOKEN = .venv\Scripts\python.exe scripts/generate_token.py --user-id usr_carol --scopes "executive:read,audit:read" --clearance 3
```

### 1. Valid Authorization & Redemption

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/downloads/authorize \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: demo-retry-0001" \
  -d '{"file_id":"file_q4_financials","purpose":"export"}'
```

Then redeem the returned `download_url`:

```bash
curl -s "http://127.0.0.1:8000<download_url>" \
  -H "Authorization: Bearer $ALICE_TOKEN"
```

### 2. Unauthorized / Missing Token (`401 UNAUTHORIZED`)

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/downloads/authorize \
  -H "Content-Type: application/json" \
  -d '{"file_id":"file_q4_financials"}'
```

### 3. Quarantined File Rejection (`403 FILE_NOT_AVAILABLE`)

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/downloads/authorize \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"file_id":"file_quarantined_dump"}'
```

### 4. Boundary / Invalid Input Rejection (`422 VALIDATION_ERROR`)

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/downloads/authorize \
  -H "Authorization: Bearer $ALICE_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"file_id":"../../etc/passwd"}'
```

### 5. Audit Trail Inspection (`GET /api/v1/audit-logs`)

```bash
curl -s "http://127.0.0.1:8000/api/v1/audit-logs?limit=10" \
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
