import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "events.db"


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    existing = {
        row["name"]
        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                capacity INTEGER NOT NULL CHECK (capacity > 0),
                is_open INTEGER NOT NULL DEFAULT 1 CHECK (is_open IN (0, 1)),
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS registrations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                full_name TEXT NOT NULL,
                reg_no TEXT NOT NULL,
                email TEXT NOT NULL,
                phone TEXT NOT NULL DEFAULT '',
                college TEXT NOT NULL DEFAULT '',
                ticket_token TEXT NOT NULL UNIQUE,
                checked_in INTEGER NOT NULL DEFAULT 0 CHECK (checked_in IN (0, 1)),
                checked_in_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE,
                UNIQUE (event_id, reg_no)
            )
            """
        )
        _ensure_column(conn, "events", "is_open", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "registrations", "phone", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "registrations", "college", "TEXT NOT NULL DEFAULT ''")
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_registrations_event_email
            ON registrations (event_id, email)
            """
        )
        conn.commit()