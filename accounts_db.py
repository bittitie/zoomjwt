"""SQLite storage for Zoom accounts (shared by the API server and manage_accounts.py)."""
import hashlib
import os
import sqlite3
from contextlib import closing

DB_PATH = os.environ.get("ZOOM_JWT_DB", "/data/accounts.db")


def hash_password(password: str) -> str:
    # Passwords are stored as SHA-256 hashes. Use long random passwords
    # (manage_accounts.py --generate-password makes one).
    return hashlib.sha256(password.encode()).hexdigest()


def connect() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS accounts (
               id               INTEGER PRIMARY KEY AUTOINCREMENT,
               account_name     TEXT NOT NULL UNIQUE,
               client_id        TEXT NOT NULL,
               client_secret    TEXT NOT NULL,
               password_hash    TEXT NOT NULL UNIQUE,
               meeting_id       TEXT NOT NULL DEFAULT '',
               meeting_password TEXT NOT NULL DEFAULT ''
           )"""
    )
    # Migrate databases created before meeting fields existed
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(accounts)")}
    for column in ("meeting_id", "meeting_password"):
        if column not in existing:
            conn.execute(f"ALTER TABLE accounts ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
    conn.commit()
    return conn


def find_by_password(password: str):
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT * FROM accounts WHERE password_hash = ?", (hash_password(password),)
        ).fetchone()


def add_account(
    name: str,
    client_id: str,
    client_secret: str,
    password: str,
    meeting_id: str = "",
    meeting_password: str = "",
) -> None:
    with closing(connect()) as conn, conn:
        conn.execute(
            "INSERT INTO accounts "
            "(account_name, client_id, client_secret, password_hash, meeting_id, meeting_password) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (name, client_id, client_secret, hash_password(password), meeting_id, meeting_password),
        )


def list_accounts():
    with closing(connect()) as conn:
        return conn.execute(
            "SELECT account_name, client_id, client_secret, password_hash, "
            "meeting_id, meeting_password FROM accounts ORDER BY account_name"
        ).fetchall()


def delete_account(name: str) -> bool:
    with closing(connect()) as conn, conn:
        return conn.execute("DELETE FROM accounts WHERE account_name = ?", (name,)).rowcount > 0


def set_password(name: str, password: str) -> bool:
    with closing(connect()) as conn, conn:
        return (
            conn.execute(
                "UPDATE accounts SET password_hash = ? WHERE account_name = ?",
                (hash_password(password), name),
            ).rowcount
            > 0
        )


def set_meeting(name: str, meeting_id: str, meeting_password: str) -> bool:
    with closing(connect()) as conn, conn:
        return (
            conn.execute(
                "UPDATE accounts SET meeting_id = ?, meeting_password = ? WHERE account_name = ?",
                (meeting_id, meeting_password, name),
            ).rowcount
            > 0
        )
