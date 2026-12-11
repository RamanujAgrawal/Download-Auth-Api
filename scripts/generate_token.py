"""CLI helper to mint signed Bearer tokens using AUTH_TOKEN_SECRET from environment."""

import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings
from app.security import create_access_token


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Mint a simulated Bearer token using AUTH_TOKEN_SECRET from .env/environment."
    )
    parser.add_argument("--user-id", required=True, help="User ID (e.g. usr_alice)")
    parser.add_argument(
        "--scopes",
        default="public:read,reports:read",
        help="Comma-separated scopes (e.g. public:read,reports:read,audit:read)",
    )
    parser.add_argument("--clearance", type=int, default=2, help="Clearance level (1-3)")
    parser.add_argument("--ttl", type=int, default=3600, help="Token TTL in seconds")
    args = parser.parse_args()

    settings = get_settings()
    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
    token = create_access_token(
        user_id=args.user_id,
        scopes=scopes,
        clearance=args.clearance,
        secret=settings.auth_token_secret,
        ttl_seconds=args.ttl,
    )
    print(token)


if __name__ == "__main__":
    main()
