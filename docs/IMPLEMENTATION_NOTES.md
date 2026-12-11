# Implementation Notes — Download Authorization API

## 1. Approach & Architecture

The prototype was built as a focused, layered FastAPI service in Python 3.12 backed by SQLite persistence. Rather than mixing HTTP routing, policy checks, and SQL queries together, the codebase separates responsibilities cleanly:

- **Configuration (`app/config.py`)**: Uses `pydantic-settings` to load runtime configuration and cryptographic secrets exclusively from environment variables (or a gitignored `.env` file). Startup validation explicitly rejects missing secrets, short secrets (< 16 chars), or unmodified `.env.example` placeholder strings.
- **Transport & Validation (`app/main.py`, `app/schemas.py`, `app/exceptions.py`)**:
  - Pydantic v2 schemas enforce strict input contracts (`extra="forbid"`, regex-constrained `file_id` and `idempotency_key` to prevent path-traversal or injection payloads, and enum-constrained `purpose`).
  - Global exception handlers normalize `ApiError`, FastAPI `RequestValidationError`, `HTTPException`, and unexpected exceptions into a single JSON error envelope tagged with a per-request `X-Request-Id`.
- **Cryptographic Security (`app/security.py`)**:
  - Implements versioned HMAC-SHA256 Bearer tokens (`v1.<payload>.<sig>`) and signed download grant URLs using Python's standard library `hmac.compare_digest` for constant-time signature verification.
  - Separating `AUTH_TOKEN_SECRET` (identity verification) from `DOWNLOAD_SIGNING_SECRET` (grant URL signing) limits blast radius if one key rotates.
- **Policy Engine & Persistence (`app/service.py`, `app/database.py`)**:
  - Enforces defense-in-depth authorization: token validity -> account status -> file existence & lifecycle (`active` vs `quarantined`/`archived`) -> scope & effective clearance (`min(token, db)`) -> explicit ACL entitlement (not revoked, not expired) -> per-user quota (`min(file_limit, entitlement_limit)`).
  - Persists grants, idempotency keys (`UNIQUE(user_id, idempotency_key)`), atomic single-use redemption (`UPDATE ... WHERE status = 'issued'`), and every `ALLOW`/`DENY` decision in `audit_logs`.

## 2. Tools & Libraries Used

| Tool / Library | Role |
|---|---|
| **Python 3.12 & FastAPI** | High-clarity REST API framework with automatic OpenAPI docs (`/docs`) |
| **Pydantic v2 & pydantic-settings** | Strict request/response validation and environment-variable config enforcement |
| **SQLite (`sqlite3`)** | Zero-dependency relational persistence for users, file catalog, ACL entitlements, download grants, and audit logs |
| **Pytest & HTTPX (`TestClient`)** | Automated unit and end-to-end integration test suite |
| **Uvicorn** | ASGI server for local execution |
| **Git & Postman / curl** | Version control, secret hygiene, and reproducible API testing |

## 3. Key Features & Acceptance Alignment

1. **Default-Deny Authorization Gate**: Unauthorized requests—missing/tampered/expired tokens, suspended accounts, insufficient scope/clearance, revoked/expired/missing entitlements, and quarantined/archived files—are deterministically rejected with `401`/`403`/`404` and recorded in `audit_logs`.
2. **Deterministic Repeated-Request Behavior**:
   - Retries carrying an `Idempotency-Key` return the cached authorization grant (`idempotent_replay: true`) without double-charging quota; reusing the same key for a different payload returns `409 IDEMPOTENCY_CONFLICT`.
   - Repeated distinct authorization requests decrement remaining quota until exhausted (`429 DOWNLOAD_QUOTA_EXCEEDED`).
   - Download links are bound to the requesting `user_id`, time-limited (`DOWNLOAD_URL_TTL_SECONDS`), signed, and single-use (`409 GRANT_ALREADY_REDEEMED` on replay).
3. **Zero Secrets in Repository**: `.env` and `*.db` are gitignored; `.env.example` holds non-functional placeholders; automated tests synthesize ephemeral random secrets in memory via `secrets.token_hex(32)`.

## 4. Three-Day Execution Summary

- **Day 1**: Defined service endpoints, strict Pydantic schemas, SQLite tables, deterministic policy order, and consistent error codes ([docs/API_CONTRACT.md](API_CONTRACT.md)).
- **Day 2**: Implemented cryptographic helpers, SQLite persistence + simulated seed dataset, authorization & redemption engine, global error handlers, and automated `pytest` tests.
- **Day 3**: Executed full success, unauthorized, invalid, and boundary test matrix; verified zero secrets in repository; authored setup guide, curl/Postman examples, implementation notes, and presentation deck.
