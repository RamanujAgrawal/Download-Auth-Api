"""Integration tests for Download Authorization API endpoints and business rules."""

import secrets
import time
from urllib.parse import parse_qs, urlparse
from fastapi.testclient import TestClient
from app.config import Settings
from app.database import db_session
from app.security import create_access_token
from app.service import authorize_download, redeem_download
from app.schemas import DownloadAuthorizeRequest


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_health_and_catalog_listing(client: TestClient, make_token) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["database"] == "connected"

    token = make_token("usr_alice", ["public:read", "reports:read"], clearance=2)
    resp = client.get("/api/v1/files", headers=_auth_header(token))
    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] == 5
    file_ids = {f["file_id"] for f in data["files"]}
    assert "file_q4_financials" in file_ids
    assert all("simulated_content" not in f for f in data["files"])


def test_authorize_and_redeem_valid_request_end_to_end(client: TestClient, make_token) -> None:
    token = make_token("usr_alice", ["public:read", "reports:read"], clearance=2)
    auth_resp = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(token),
        json={"file_id": "file_q4_financials", "purpose": "export"},
    )
    assert auth_resp.status_code == 200
    body = auth_resp.json()
    assert body["authorized"] is True
    assert body["file_id"] == "file_q4_financials"
    assert body["remaining_quota"] == 1
    assert body["idempotent_replay"] is False
    assert body["download_url"].startswith("/api/v1/downloads/grt_")

    dl_resp = client.get(body["download_url"], headers=_auth_header(token))
    assert dl_resp.status_code == 200
    assert "Confidential Q4 Financial Summary" in dl_resp.text
    assert 'attachment; filename="q4-2026-financial-summary.txt"' in dl_resp.headers["Content-Disposition"]

    # Repeated redemption of the same single-use grant must fail
    replay_dl = client.get(body["download_url"], headers=_auth_header(token))
    assert replay_dl.status_code == 409
    assert replay_dl.json()["error"]["code"] == "GRANT_ALREADY_REDEEMED"


def test_public_file_accessible_to_low_clearance_user(client: TestClient, make_token) -> None:
    token = make_token("usr_bob", ["public:read"], clearance=1)
    resp = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(token),
        json={"file_id": "file_public_handbook"},
    )
    assert resp.status_code == 200
    assert resp.json()["remaining_quota"] == 4


def test_reject_unauthenticated_and_malformed_auth_requests(client: TestClient, make_token) -> None:
    missing = client.post("/api/v1/downloads/authorize", json={"file_id": "file_public_handbook"})
    assert missing.status_code == 401
    assert missing.json()["error"]["code"] == "UNAUTHORIZED"

    bad_scheme = client.post(
        "/api/v1/downloads/authorize",
        headers={"Authorization": "Basic abc123"},
        json={"file_id": "file_public_handbook"},
    )
    assert bad_scheme.status_code == 401
    assert bad_scheme.json()["error"]["code"] == "UNAUTHORIZED"

    expired_token = make_token(
        "usr_alice",
        ["reports:read"],
        clearance=2,
        ttl_seconds=30,
        issued_at=int(time.time()) - 120,
    )
    expired = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(expired_token),
        json={"file_id": "file_q4_financials"},
    )
    assert expired.status_code == 401
    assert expired.json()["error"]["code"] == "TOKEN_EXPIRED"


def test_reject_unauthorized_business_rules(client: TestClient, make_token) -> None:
    # 1. Suspended user
    dave_token = make_token("usr_dave_suspended", ["reports:read"], clearance=2)
    r_susp = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(dave_token),
        json={"file_id": "file_q4_financials"},
    )
    assert r_susp.status_code == 403
    assert r_susp.json()["error"]["code"] == "ACCOUNT_SUSPENDED"

    # 2. Unknown user
    ghost_token = make_token("usr_ghost", ["public:read"], clearance=3)
    r_ghost = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(ghost_token),
        json={"file_id": "file_public_handbook"},
    )
    assert r_ghost.status_code == 403
    assert r_ghost.json()["error"]["code"] == "ACCOUNT_NOT_FOUND"

    # 3. Missing scope
    alice_no_scope = make_token("usr_alice", ["public:read"], clearance=2)
    r_scope = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(alice_no_scope),
        json={"file_id": "file_q4_financials"},
    )
    assert r_scope.status_code == 403
    assert r_scope.json()["error"]["code"] == "INSUFFICIENT_PERMISSIONS"

    # 4. Missing entitlement
    alice_full = make_token("usr_alice", ["reports:read", "executive:read"], clearance=3)
    r_no_ent = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(alice_full),
        json={"file_id": "file_board_strategy"},
    )
    # Alice DB clearance is 2 while file_board_strategy requires 3 -> INSUFFICIENT_PERMISSIONS
    assert r_no_ent.status_code == 403
    assert r_no_ent.json()["error"]["code"] == "INSUFFICIENT_PERMISSIONS"

    # 5. Revoked entitlement
    bob_reports = make_token("usr_bob", ["reports:read"], clearance=2)
    r_bob_clearance = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(bob_reports),
        json={"file_id": "file_q4_financials"},
    )
    assert r_bob_clearance.status_code == 403
    assert r_bob_clearance.json()["error"]["code"] == "INSUFFICIENT_PERMISSIONS"

    # 6. Expired entitlement
    carol_reports = make_token("usr_carol", ["reports:read"], clearance=3)
    r_expired_ent = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(carol_reports),
        json={"file_id": "file_q4_financials"},
    )
    assert r_expired_ent.status_code == 403
    assert r_expired_ent.json()["error"]["code"] == "ENTITLEMENT_EXPIRED"

    # 7. Quarantined & archived files rejected even with valid entitlement
    alice_reports = make_token("usr_alice", ["reports:read"], clearance=2)
    r_quar = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(alice_reports),
        json={"file_id": "file_quarantined_dump"},
    )
    assert r_quar.status_code == 403
    assert r_quar.json()["error"]["code"] == "FILE_NOT_AVAILABLE"

    r_arch = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(alice_reports),
        json={"file_id": "file_archived_2022"},
    )
    assert r_arch.status_code == 403
    assert r_arch.json()["error"]["code"] == "FILE_NOT_AVAILABLE"

    # 8. Non-existent file
    r_404 = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(alice_reports),
        json={"file_id": "file_unknown_999"},
    )
    assert r_404.status_code == 404
    assert r_404.json()["error"]["code"] == "FILE_NOT_FOUND"


def test_revoked_entitlement_and_missing_acl_rejected(
    client: TestClient, test_settings: Settings, make_token
) -> None:
    # Lower min_clearance temporarily or test revoked entitlement directly with sufficient clearance
    with db_session(test_settings.database_url) as conn:
        conn.execute("UPDATE users SET clearance = 2 WHERE user_id = 'usr_bob'")
        conn.execute("UPDATE users SET clearance = 3 WHERE user_id = 'usr_alice'")

    bob_token = make_token("usr_bob", ["reports:read"], clearance=2)
    r_revoked = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(bob_token),
        json={"file_id": "file_q4_financials"},
    )
    assert r_revoked.status_code == 403
    assert r_revoked.json()["error"]["code"] == "ENTITLEMENT_REVOKED"

    alice_exec = make_token("usr_alice", ["executive:read"], clearance=3)
    r_no_acl = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(alice_exec),
        json={"file_id": "file_board_strategy"},
    )
    assert r_no_acl.status_code == 403
    assert r_no_acl.json()["error"]["code"] == "ACCESS_DENIED"


def test_validation_and_boundary_cases(client: TestClient, make_token) -> None:
    token = make_token("usr_alice", ["reports:read"], clearance=2)

    # Path traversal attempt in file_id
    r_traversal = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(token),
        json={"file_id": "../../etc/passwd"},
    )
    assert r_traversal.status_code == 422
    assert r_traversal.json()["error"]["code"] == "VALIDATION_ERROR"

    # Too short file_id boundary (2 chars, min is 3)
    r_short = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(token),
        json={"file_id": "ab"},
    )
    assert r_short.status_code == 422
    assert r_short.json()["error"]["code"] == "VALIDATION_ERROR"

    # Extra unexpected field rejected
    r_extra = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(token),
        json={"file_id": "file_q4_financials", "admin_override": True},
    )
    assert r_extra.status_code == 422
    assert r_extra.json()["error"]["code"] == "VALIDATION_ERROR"

    # Invalid Idempotency-Key header
    r_bad_idem = client.post(
        "/api/v1/downloads/authorize",
        headers={**_auth_header(token), "Idempotency-Key": "short"},
        json={"file_id": "file_q4_financials"},
    )
    assert r_bad_idem.status_code == 422
    assert r_bad_idem.json()["error"]["code"] == "VALIDATION_ERROR"

    # Header and body idempotency_key mismatch
    r_mismatch = client.post(
        "/api/v1/downloads/authorize",
        headers={**_auth_header(token), "Idempotency-Key": "idem-key-header-1"},
        json={"file_id": "file_q4_financials", "idempotency_key": "idem-key-body-2"},
    )
    assert r_mismatch.status_code == 400
    assert r_mismatch.json()["error"]["code"] == "IDEMPOTENCY_KEY_MISMATCH"


def test_repeated_requests_idempotency_and_quota_enforcement(
    client: TestClient, make_token
) -> None:
    token = make_token("usr_alice", ["reports:read"], clearance=2)
    idem_headers = {**_auth_header(token), "Idempotency-Key": "retry-key-0001"}

    # 1st call issues grant
    r1 = client.post(
        "/api/v1/downloads/authorize",
        headers=idem_headers,
        json={"file_id": "file_q4_financials", "purpose": "view"},
    )
    assert r1.status_code == 200
    assert r1.json()["idempotent_replay"] is False
    assert r1.json()["remaining_quota"] == 1

    # 2nd call with same Idempotency-Key replays identical grant without consuming quota
    r2 = client.post(
        "/api/v1/downloads/authorize",
        headers=idem_headers,
        json={"file_id": "file_q4_financials", "purpose": "view"},
    )
    assert r2.status_code == 200
    assert r2.json()["idempotent_replay"] is True
    assert r2.json()["grant_id"] == r1.json()["grant_id"]
    assert r2.json()["download_url"] == r1.json()["download_url"]
    assert r2.json()["remaining_quota"] == 1

    # Reusing same Idempotency-Key with different payload -> 409 IDEMPOTENCY_CONFLICT
    r_conflict = client.post(
        "/api/v1/downloads/authorize",
        headers=idem_headers,
        json={"file_id": "file_q4_financials", "purpose": "export"},
    )
    assert r_conflict.status_code == 409
    assert r_conflict.json()["error"]["code"] == "IDEMPOTENCY_CONFLICT"

    # 2nd distinct request consumes remaining quota slot (limit is 2)
    r3 = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(token),
        json={"file_id": "file_q4_financials", "purpose": "view"},
    )
    assert r3.status_code == 200
    assert r3.json()["remaining_quota"] == 0

    # 3rd distinct request exceeds quota -> 429 DOWNLOAD_QUOTA_EXCEEDED
    r4 = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(token),
        json={"file_id": "file_q4_financials", "purpose": "view"},
    )
    assert r4.status_code == 429
    assert r4.json()["error"]["code"] == "DOWNLOAD_QUOTA_EXCEEDED"


def test_download_link_tampering_user_mismatch_and_expiration(
    client: TestClient, test_settings: Settings, make_token
) -> None:
    alice_token = make_token("usr_alice", ["reports:read"], clearance=2)
    bob_token = make_token("usr_bob", ["public:read"], clearance=1)

    auth_resp = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(alice_token),
        json={"file_id": "file_q4_financials"},
    )
    download_url = auth_resp.json()["download_url"]
    parsed = urlparse(download_url)
    params = parse_qs(parsed.query)
    grant_id = parsed.path.rsplit("/", 1)[-1]
    expires = params["expires"][0]
    signature = params["signature"][0]

    # Another user cannot redeem Alice's grant
    r_wrong_user = client.get(download_url, headers=_auth_header(bob_token))
    assert r_wrong_user.status_code == 403
    assert r_wrong_user.json()["error"]["code"] == "USER_MISMATCH"

    # Tampered signature rejected
    tampered_sig = "0" * len(signature)
    r_tampered = client.get(
        f"/api/v1/downloads/{grant_id}?expires={expires}&signature={tampered_sig}",
        headers=_auth_header(alice_token),
    )
    assert r_tampered.status_code == 403
    assert r_tampered.json()["error"]["code"] == "INVALID_SIGNATURE"

    # Expired link rejected deterministically at service layer
    with db_session(test_settings.database_url) as conn:
        from app.security import verify_access_token

        principal = verify_access_token(alice_token, test_settings.auth_token_secret)
        try:
            redeem_download(
                conn=conn,
                principal=principal,
                grant_id=grant_id,
                expires=int(expires),
                signature=signature,
                request_id="req_expired_check",
                settings=test_settings,
                now=int(expires) + 10,
            )
            assert False, "Expected expired link error"
        except Exception as exc:
            assert exc.code == "DOWNLOAD_LINK_EXPIRED"
            assert exc.status_code == 410


def test_audit_logs_require_audit_scope_and_record_decisions(
    client: TestClient, make_token
) -> None:
    alice_token = make_token("usr_alice", ["reports:read"], clearance=2)
    carol_token = make_token("usr_carol", ["executive:read", "audit:read"], clearance=3)

    # Trigger one allow and one deny
    client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(alice_token),
        json={"file_id": "file_q4_financials"},
    )
    client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(alice_token),
        json={"file_id": "file_quarantined_dump"},
    )

    # Alice lacks audit:read
    r_forbidden = client.get("/api/v1/audit-logs", headers=_auth_header(alice_token))
    assert r_forbidden.status_code == 403
    assert r_forbidden.json()["error"]["code"] == "INSUFFICIENT_PERMISSIONS"

    # Carol can read audit logs
    r_logs = client.get("/api/v1/audit-logs?limit=10", headers=_auth_header(carol_token))
    assert r_logs.status_code == 200
    logs = r_logs.json()["logs"]
    assert len(logs) >= 2
    decisions = {(entry["decision"], entry["reason_code"]) for entry in logs}
    assert ("ALLOW", "AUTHORIZED") in decisions
    assert ("DENY", "FILE_NOT_AVAILABLE") in decisions


def test_prototype_console_and_demo_token_endpoint(
    client: TestClient, test_settings: Settings
) -> None:
    console_resp = client.get("/")
    assert console_resp.status_code == 200
    assert "Download Authorization API" in console_resp.text

    demo_resp = client.post("/api/v1/demo/token", json={"persona": "alice"})
    assert demo_resp.status_code == 200
    token_data = demo_resp.json()
    assert token_data["user_id"] == "usr_alice"
    assert token_data["token"].startswith("v1.")

    # Token from demo sandbox still passes real authorization gates
    auth_resp = client.post(
        "/api/v1/downloads/authorize",
        headers=_auth_header(token_data["token"]),
        json={"file_id": "file_quarantined_dump"},
    )
    assert auth_resp.status_code == 403
    assert auth_resp.json()["error"]["code"] == "FILE_NOT_AVAILABLE"

    # Invalid persona rejected cleanly
    bad_persona = client.post("/api/v1/demo/token", json={"persona": "superuser"})
    assert bad_persona.status_code == 422
    assert bad_persona.json()["error"]["code"] == "VALIDATION_ERROR"

    # Disabled demo mode blocks endpoint
    disabled_settings = test_settings.model_copy(update={"enable_demo_console": False})
    from app.main import create_app

    with TestClient(create_app(settings_override=disabled_settings)) as locked_client:
        locked_resp = locked_client.post("/api/v1/demo/token", json={"persona": "alice"})
        assert locked_resp.status_code == 404
        assert locked_resp.json()["error"]["code"] == "DEMO_DISABLED"
