"""
Server-side session store (the Secure Session Management tactic).

The browser only holds an opaque, random token in the session cookie. Everything else (who the
user is, the CSRF token, display preferences, timestamps) lives in the `sessions` table, keyed by
the SHA-256 of that token, so a copied database does not hand out usable session cookies.
"""
import hashlib
import secrets
import time

from . import config

PREF_DEFAULTS = {"week_start": "sun", "clock": "12"}
PREF_CHOICES = {"week_start": ("sun", "mon"), "clock": ("12", "24")}


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create(db, user_id=None, prefs=None):
    """Issue a brand-new session (R3: 256-bit CSPRNG token). Returns (token, row)."""
    now = time.time()
    db.execute("DELETE FROM sessions WHERE last_seen < ? OR created_at < ?",          # purge expired sessions
               (now - config.IDLE_TIMEOUT_SECONDS, now - config.ABSOLUTE_TIMEOUT_SECONDS))
    token = secrets.token_urlsafe(32)
    row = {"id_hash": token_hash(token), "user_id": user_id, "csrf_token": secrets.token_urlsafe(32),
           "flash": None, "created_at": now, "last_seen": now, **PREF_DEFAULTS}
    for key in PREF_DEFAULTS:
        if prefs and prefs.get(key) in PREF_CHOICES[key]:
            row[key] = prefs[key]
    db.execute("INSERT INTO sessions (id_hash, user_id, csrf_token, week_start, clock, flash, created_at, last_seen) "
               "VALUES (:id_hash, :user_id, :csrf_token, :week_start, :clock, :flash, :created_at, :last_seen)", row)
    db.commit()
    return token, row


def load(db, token):
    """Validate a cookie token. Returns the session row, or None if unknown or expired (R4)."""
    if not token or len(token) > 128:
        return None
    row = db.execute("SELECT * FROM sessions WHERE id_hash = ?", (token_hash(token),)).fetchone()
    if row is None:
        return None
    now = time.time()
    if now - row["last_seen"] > config.IDLE_TIMEOUT_SECONDS or now - row["created_at"] > config.ABSOLUTE_TIMEOUT_SECONDS:
        destroy(db, row["id_hash"])
        return None
    db.execute("UPDATE sessions SET last_seen = ? WHERE id_hash = ?", (now, row["id_hash"]))
    db.commit()
    row = dict(row)
    row["last_seen"] = now
    return row


def destroy(db, id_hash):
    db.execute("DELETE FROM sessions WHERE id_hash = ?", (id_hash,))
    db.commit()


def destroy_all_for_user(db, user_id):
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    db.commit()


def set_field(db, id_hash, field, value):
    if field == "flash" or (field in PREF_CHOICES and value in PREF_CHOICES[field]):
        db.execute(f"UPDATE sessions SET {field} = ? WHERE id_hash = ?", (value, id_hash))
        db.commit()
