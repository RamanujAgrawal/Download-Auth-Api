"""SQLite database connection management, schema initialization, and seed data."""

from contextlib import contextmanager
from pathlib import Path
import sqlite3
from typing import Iterator
from app.exceptions import ApiError


def resolve_sqlite_path(database_url: str) -> str:
    """Extract filesystem path or :memory: target from a sqlite:/// URL."""
    if database_url.startswith("sqlite:///"):
        raw_path = database_url[len("sqlite:///") :]
        if raw_path != ":memory:":
            Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
        return raw_path
    if database_url == ":memory:":
        return ":memory:"
    raise ValueError(f"Unsupported DATABASE_URL scheme: {database_url}")


def create_connection(database_url: str) -> sqlite3.Connection:
    """Open a SQLite connection configured with row factory and foreign keys."""
    db_path = resolve_sqlite_path(database_url)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def db_session(database_url: str, *, auto_init: bool = True) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a transactional SQLite connection."""
    conn = create_connection(database_url)
    try:
        if auto_init:
            has_users = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"
            ).fetchone()
            if has_users is None:
                conn.executescript(SCHEMA_SQL)
                _seed_simulated_data(conn)
        yield conn
        conn.commit()
    except ApiError:
        # Persist DENY audit log records written prior to controlled business rejections.
        conn.commit()
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    clearance INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'suspended'))
);

CREATE TABLE IF NOT EXISTS files (
    file_id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    required_scope TEXT NOT NULL,
    min_clearance INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'archived', 'quarantined')),
    max_downloads_per_user INTEGER NOT NULL,
    is_public INTEGER NOT NULL DEFAULT 0,
    simulated_content TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entitlements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL REFERENCES users(user_id),
    file_id TEXT NOT NULL REFERENCES files(file_id),
    max_downloads INTEGER NOT NULL,
    expires_at INTEGER,
    revoked INTEGER NOT NULL DEFAULT 0,
    UNIQUE(user_id, file_id)
);

CREATE TABLE IF NOT EXISTS download_grants (
    grant_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id),
    file_id TEXT NOT NULL REFERENCES files(file_id),
    purpose TEXT NOT NULL,
    idempotency_key TEXT,
    download_url TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('issued', 'redeemed', 'revoked')),
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    redeemed_at TEXT,
    UNIQUE(user_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    user_id TEXT,
    file_id TEXT,
    action TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY')),
    reason_code TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def init_db(database_url: str, seed: bool = True) -> None:
    """Create database tables and optionally populate simulated seed records."""
    with db_session(database_url, auto_init=False) as conn:
        conn.executescript(SCHEMA_SQL)
        if seed:
            _seed_simulated_data(conn)


def _seed_simulated_data(conn: sqlite3.Connection) -> None:
    """Insert deterministic fictional users, files, and entitlements if empty."""
    existing_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing_users > 0:
        return

    users = [
        ("usr_alice", "alice@vaultdrop.example", "analyst", 2, "active"),
        ("usr_bob", "bob@vaultdrop.example", "contractor", 1, "active"),
        ("usr_carol", "carol@vaultdrop.example", "auditor", 3, "active"),
        ("usr_dave_suspended", "dave@vaultdrop.example", "analyst", 2, "suspended"),
    ]
    conn.executemany(
        "INSERT INTO users (user_id, email, role, clearance, status) VALUES (?, ?, ?, ?, ?)",
        users,
    )

    files = [
        (
            "file_public_handbook",
            "vaultdrop-security-handbook.txt",
            "text/plain",
            128,
            "public:read",
            1,
            "active",
            5,
            1,
            "VaultDrop Digital - Public Security Handbook (Simulated File Payload)\n",
        ),
        (
            "file_q4_financials",
            "q4-2026-financial-summary.txt",
            "text/plain",
            256,
            "reports:read",
            2,
            "active",
            2,
            0,
            "VaultDrop Digital - Confidential Q4 Financial Summary (Simulated Payload)\n",
        ),
        (
            "file_board_strategy",
            "board-strategy-2027.txt",
            "text/plain",
            512,
            "executive:read",
            3,
            "active",
            1,
            0,
            "VaultDrop Digital - Restricted 2027 Board Strategy (Simulated Payload)\n",
        ),
        (
            "file_quarantined_dump",
            "incident-dump-quarantined.txt",
            "text/plain",
            64,
            "reports:read",
            1,
            "quarantined",
            3,
            0,
            "QUARANTINED PAYLOAD - SHOULD NEVER BE SERVED\n",
        ),
        (
            "file_archived_2022",
            "legacy-audit-2022.txt",
            "text/plain",
            96,
            "reports:read",
            1,
            "archived",
            3,
            0,
            "ARCHIVED PAYLOAD - READ ACCESS RETIRED\n",
        ),
    ]
    conn.executemany(
        """
        INSERT INTO files (
            file_id, filename, content_type, size_bytes, required_scope,
            min_clearance, status, max_downloads_per_user, is_public, simulated_content
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        files,
    )

    entitlements = [
        ("usr_alice", "file_q4_financials", 2, None, 0),
        ("usr_alice", "file_quarantined_dump", 3, None, 0),
        ("usr_alice", "file_archived_2022", 3, None, 0),
        ("usr_bob", "file_q4_financials", 2, None, 1),  # revoked
        ("usr_carol", "file_board_strategy", 2, None, 0),
        ("usr_carol", "file_q4_financials", 2, 1700000000, 0),  # expired
        ("usr_dave_suspended", "file_q4_financials", 3, None, 0),
    ]
    conn.executemany(
        """
        INSERT INTO entitlements (user_id, file_id, max_downloads, expires_at, revoked)
        VALUES (?, ?, ?, ?, ?)
        """,
        entitlements,
    )
