"""Utility script to initialize and seed the simulated SQLite database."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings
from app.database import init_db


def main() -> None:
    settings = get_settings()
    init_db(settings.database_url, seed=True)
    print(f"Database initialized and seeded at: {settings.database_url}")


if __name__ == "__main__":
    main()
