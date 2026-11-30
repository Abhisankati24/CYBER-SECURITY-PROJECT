import sqlite3
from datetime import datetime, timezone
from config import Config

def get_db_connection(db_path=None):
    path = db_path or Config.DATABASE_PATH
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn

def init_db(db_path=None):
    conn = get_db_connection(db_path)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            totp_secret TEXT,
            is_2fa_enabled INTEGER NOT NULL DEFAULT 0,
            last_used_totp_step INTEGER,
            failed_login_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            created_at TEXT NOT NULL,
            last_login_at TEXT
        );
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            email TEXT,
            event_type TEXT NOT NULL,
            status TEXT NOT NULL,
            ip_address TEXT,
            details TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
        );
    """)

    conn.commit()
    conn.close()

def log_security_event(event_type, status, email=None, user_id=None, ip_address="127.0.0.1", details="", db_path=None):
    conn = get_db_connection(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    conn.execute(
        """
        INSERT INTO audit_logs (user_id, email, event_type, status, ip_address, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, email, event_type, status, ip_address, details, now_iso)
    )
    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()
    print(f"[OK] Database initialized successfully at: {Config.DATABASE_PATH}")
