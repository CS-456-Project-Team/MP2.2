"""SQLite schema, connection handling and seed data."""
import calendar
import datetime as dt
import sqlite3
import time

from flask import current_app, g
from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,            -- salted scrypt hash, never the plaintext (R1)
    role          TEXT NOT NULL CHECK (role IN ('user', 'admin')),
    disabled      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
    id_hash    TEXT PRIMARY KEY,            -- SHA-256 of the cookie token; the raw token is never stored (R3)
    user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,   -- NULL = anonymous visitor
    csrf_token TEXT NOT NULL,
    week_start TEXT NOT NULL DEFAULT 'sun' CHECK (week_start IN ('sun', 'mon')),
    clock      TEXT NOT NULL DEFAULT '12' CHECK (clock IN ('12', '24')),
    flash      TEXT,
    created_at REAL NOT NULL,
    last_seen  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS login_attempts (
    username     TEXT PRIMARY KEY,          -- tracked for every name tried, existing or not (R2)
    failures     INTEGER NOT NULL DEFAULT 0,
    first_failed REAL,
    locked_until REAL
);
CREATE TABLE IF NOT EXISTS events (         -- private appointments, visible only to their owner (R6)
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title      TEXT NOT NULL,
    day        TEXT NOT NULL,               -- YYYY-MM-DD
    start_time TEXT,                        -- HH:MM, NULL = all day
    end_time   TEXT,
    location   TEXT NOT NULL DEFAULT '',
    notes      TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS public_events (  -- site-wide calendar, managed only by admins (R7)
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    title      TEXT NOT NULL,
    day        TEXT NOT NULL,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL
);
"""

SEED_USERS = [
    ("user1", "Passw0rd!user1", "user"),
    ("user2", "Passw0rd!user2", "user"),
    ("admin", "Passw0rd!admin", "admin"),
]

# (day of the current month, start, end, title, location, notes). Days past the month's end are clamped.
SEED_EVENTS = {
    "user1": [(4, "15:00", "16:00", "CS456 group meeting", "Library, room 210", "Bring the QAS drafts."),
              (11, "09:30", "10:00", "Dentist", "Old Town Dental", ""),
              (19, None, None, "Mom's birthday", "", "Call before noon.")],
    "user2": [(6, "17:00", "18:00", "Private: therapy appointment", "Health Center", "user1 must never see this."),
              (13, "07:15", None, "Flight to Denver", "Gate B12", "Confirmation code QX7P2.")],
    "admin": [(25, "10:00", "11:00", "Quarterly account review", "Admin office", "")],
}
SEED_PUBLIC = [(1, "Datebook maintenance window"), (15, "Campus closed (staff holiday)"),
               (28, "Final project demo day")]


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path):
    """Create the schema; seed test accounts and events (in the current month) the first time."""
    conn = connect(path)
    conn.executescript(SCHEMA)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        today = dt.date.today()
        last = calendar.monthrange(today.year, today.month)[1]

        def day(n):
            return today.replace(day=min(n, last)).isoformat()

        now, admin_id = time.time(), None
        for username, password, role in SEED_USERS:
            uid = conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                               (username, generate_password_hash(password), role)).lastrowid
            admin_id = uid if role == "admin" else admin_id
            for d, start, end, title, location, notes in SEED_EVENTS[username]:
                conn.execute("INSERT INTO events (owner_id, title, day, start_time, end_time, location, notes, "
                             "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                             (uid, title, day(d), start, end, location, notes, now))
        for d, title in SEED_PUBLIC:
            conn.execute("INSERT INTO public_events (title, day, created_by) VALUES (?, ?, ?)",
                         (title, day(d), admin_id))
        conn.commit()
    conn.close()
