from datetime import UTC, datetime
from pathlib import Path

from backend.db.session import async_session_maker, close_db, get_db, init_db

# Project root is two levels up from backend
_PROJECT_ROOT = Path(__file__).parent.parent.parent
_DATABASE_PATH = str(_PROJECT_ROOT / "data" / "honeytrap.db")


def utc_now():
    return datetime.now(UTC).isoformat()


def connect():
    import sqlite3

    conn = sqlite3.connect(_DATABASE_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


__all__ = ["async_session_maker", "close_db", "connect", "get_db", "init_db", "utc_now"]
