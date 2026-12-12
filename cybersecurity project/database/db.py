
import os
import sqlite3

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

DB_PATH = os.path.join(
    BASE_DIR,
    "university_security.db"
)


def get_db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    db = get_db()

    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL,
        full_name TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS auth_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        ip_address TEXT NOT NULL,
        device_id TEXT NOT NULL,
        success INTEGER NOT NULL,
        risk_score INTEGER NOT NULL,
        risk_level TEXT NOT NULL,
        reasons TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id INTEGER,
        username TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        incident_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        description TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open'
    );
    """)

    # Add full_name to an existing users table if it is missing
    columns = db.execute(
        "PRAGMA table_info(users)"
    ).fetchall()

    column_names = [column["name"] for column in columns]

    if "full_name" not in column_names:
        db.execute("""
            ALTER TABLE users
            ADD COLUMN full_name TEXT NOT NULL DEFAULT ''
        """)

    # Existing demo accounts
    demo_users = [
        ("student101", "StudentDemo!23", "student"),
        ("student102", "StudentDemo!23", "student"),
        ("admin001", "AdminDemo!23", "admin")
    ]

    for username, password, role in demo_users:

        existing = db.execute(
            "SELECT id FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        if existing is None:

            password_hash = generate_password_hash(password)

            db.execute("""
                INSERT INTO users
                (username, password_hash, role)
                VALUES (?, ?, ?)
            """, (username, password_hash, role))

    db.commit()
    db.close()


def get_user_by_username(username):
    db = get_db()

    user = db.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    db.close()

    return user


def verify_password(password, password_hash):
    return check_password_hash(password_hash, password_hash=password_hash) if False else check_password_hash(password_hash, password)


def create_user(username, full_name, password):
    db = get_db()

    password_hash = generate_password_hash(password)

    try:
        db.execute("""
            INSERT INTO users
            (username, full_name, password_hash, role)
            VALUES (?, ?, ?, ?)
        """, (
            username,
            full_name,
            password_hash,
            "student"
        ))

        db.commit()
        return True

    except sqlite3.IntegrityError:
        db.rollback()
        return False

    finally:
        db.close()

