# Download Authorization API — Service Contract (Day 1 Specification)

## 1. Overview

The **Download Authorization API** is a standalone prototype for a simulated file-vault client (**VaultDrop Digital**). Its primary gate is **rejecting unauthorized file requests** while issuing short-lived, cryptographically signed, single-use download grants to authorized callers.

All endpoints use JSON over HTTP, attach an `X-Request-Id` response header, and return a unified error envelope on failure.

---

## 2. Authentication & Secrets

- **Caller Authentication**: `Authorization: Bearer <token>`
  - Signed with HMAC-SHA256 using `AUTH_TOKEN_SECRET` (environment variable).
  - Required claims: `sub` (`user_id`), `scopes` (list of strings), `clearance` (int 1–3), `iat`, `exp`, `jti`.
- **Download Link Signing**: HMAC-SHA256 signature computed over `grant_id:user_id:file_id:expires` using `DOWNLOAD_SIGNING_SECRET` (environment variable).

---

## 3. Endpoints

| Method | Path | Auth Required | Purpose |
|---|---|---|---|
| `GET` | `/health` | No | Service & SQLite database liveness check |
| `GET` | `/api/v1/files` | Bearer Token | List sanitized file catalog metadata |
| `POST` | `/api/v1/downloads/authorize` | Bearer Token | Evaluate authorization rules and issue a signed download grant |
| `GET` | `/api/v1/downloads/{grant_id}` | Bearer Token + Signed Query | Validate signature, ownership, expiry, and redeem once |
| `GET` | `/api/v1/audit-logs` | Bearer Token (`audit:read`) | Inspect persisted ALLOW/DENY audit records |

---

## 4. Primary Endpoint: `POST /api/v1/downloads/authorize`

### Request Headers
- `Authorization: Bearer <token>` (Required)
- `Idempotency-Key: <string>` (Optional, `^[a-zA-Z0-9_-]{8,64}$`)
- `X-Request-Id: <string>` (Optional, generated automatically if omitted)

### Request Body (`DownloadAuthorizeRequest`)
Unknown fields are rejected (`extra="forbid"`).

```json
{
  "file_id": "file_q4_financials",
  "purpose": "export",
  "idempotency_key": "retry-key-20261211-01"
}
```

| Field | Type | Constraints | Default |
|---|---|---|---|
| `file_id` | `string` | Required, 3–64 chars, `^[a-zA-Z0-9_-]+$` | — |
| `purpose` | `enum` | `"view"` \| `"export"` \| `"backup"` | `"view"` |
| `idempotency_key` | `string \| null` | Optional, 8–64 chars, `^[a-zA-Z0-9_-]+$` | `null` |

### Success Response (`200 OK` — `DownloadAuthorizeResponse`)

```json
{
  "authorized": true,
  "grant_id": "grt_a1b2c3d4e5f6a1b2c3d4e5f6",
  "file_id": "file_q4_financials",
  "filename": "q4-2026-financial-summary.txt",
  "content_type": "text/plain",
  "size_bytes": 256,
  "download_url": "/api/v1/downloads/grt_a1b2c3d4e5f6a1b2c3d4e5f6?expires=1796968200&signature=...",
  "expires_at": "2026-12-11T05:50:00+00:00",
  "ttl_seconds": 300,
  "remaining_quota": 1,
  "idempotent_replay": false,
  "request_id": "req_9f8e7d6c5b4a3210"
}
```

---

## 5. Business Rules Evaluation Order

1. **Token Authentication**: Reject missing, malformed, tampered, or expired Bearer tokens (`401`).
2. **Idempotency Resolution**:
   - If `Idempotency-Key` header and body `idempotency_key` both exist and differ -> `400 IDEMPOTENCY_KEY_MISMATCH`.
   - If `(user_id, idempotency_key)` exists with matching `file_id` and `purpose` -> return the original grant with `idempotent_replay: true` without consuming quota (`200 OK`).
   - If `(user_id, idempotency_key)` exists with a different `file_id` or `purpose` -> `409 IDEMPOTENCY_CONFLICT`.
3. **Account Verification**: User must exist in `users` and have `status == "active"` (`403`).
4. **File Existence & Availability**: File must exist (`404`) and have `status == "active"` (`403` for `quarantined` or `archived`).
5. **Scope & Clearance**: Token must contain `file.required_scope` and `min(token.clearance, user.clearance) >= file.min_clearance` (`403`).
6. **Entitlement / ACL**: Non-public files require an explicit row in `entitlements` that is not revoked and not expired (`403`).
7. **Per-User Download Quota**: Count of `redeemed` + unexpired `issued` grants for `(user_id, file_id)` must be strictly below `min(file.max_downloads_per_user, entitlement.max_downloads)` (`429`).
8. **Single-Use Signed Grant Redemption (`GET /api/v1/downloads/{grant_id}`)**:
   - Grant must belong to authenticated caller (`403 USER_MISMATCH`), have valid HMAC signature (`403 INVALID_SIGNATURE`), not be expired (`410 DOWNLOAD_LINK_EXPIRED`), and be atomically transitioned from `issued` to `redeemed` (`409 GRANT_ALREADY_REDEEMED`).

---

## 6. Standardized Error Envelope & Codes

Every error across validation, authentication, authorization, and runtime faults returns:

```json
{
  "error": {
    "code": "ACCESS_DENIED",
    "message": "User is not entitled to download the requested file.",
    "request_id": "req_1a2b3c4d5e6f7a8b",
    "details": []
  }
}
```

| HTTP Status | Error Code | Condition |
|---|---|---|
| `400` | `IDEMPOTENCY_KEY_MISMATCH` | Header and body idempotency keys disagree |
| `401` | `UNAUTHORIZED` | Missing header or non-Bearer scheme |
| `401` | `INVALID_TOKEN` | Malformed token, bad signature, or invalid claims |
| `401` | `TOKEN_EXPIRED` | Token `exp` timestamp has passed |
| `403` | `ACCOUNT_NOT_FOUND` | Authenticated `sub` not present in directory |
| `403` | `ACCOUNT_SUSPENDED` | User account is suspended |
| `403` | `FILE_NOT_AVAILABLE` | File is `quarantined` or `archived` |
| `403` | `INSUFFICIENT_PERMISSIONS` | Missing scope or clearance level |
| `403` | `ACCESS_DENIED` | No entitlement exists for non-public file |
| `403` | `ENTITLEMENT_REVOKED` | Entitlement has `revoked = 1` |
| `403` | `ENTITLEMENT_EXPIRED` | Entitlement `expires_at` has passed |
| `403` | `USER_MISMATCH` | Caller tried to redeem another user's grant |
| `403` | `INVALID_SIGNATURE` | Download URL HMAC signature mismatch |
| `404` | `FILE_NOT_FOUND` / `GRANT_NOT_FOUND` | Requested file or grant ID does not exist |
| `409` | `IDEMPOTENCY_CONFLICT` | Same idempotency key reused with different payload |
| `409` | `GRANT_ALREADY_REDEEMED` | Download grant was already used |
| `410` | `DOWNLOAD_LINK_EXPIRED` | Signed download URL TTL expired |
| `422` | `VALIDATION_ERROR` | Schema, regex, enum, or unknown field failure |
| `429` | `DOWNLOAD_QUOTA_EXCEEDED` | User exhausted allowed downloads for the file |

---

## 7. SQLite Data Schema

- `users (user_id, email, role, clearance, status)`
- `files (file_id, filename, content_type, size_bytes, required_scope, min_clearance, status, max_downloads_per_user, is_public, simulated_content)`
- `entitlements (id, user_id, file_id, max_downloads, expires_at, revoked)`
- `download_grants (grant_id, user_id, file_id, purpose, idempotency_key, download_url, status, expires_at, created_at, redeemed_at)`
- `audit_logs (id, request_id, user_id, file_id, action, decision, reason_code, created_at)`
