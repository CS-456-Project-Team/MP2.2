"""Password verification and per-username login throttling."""
import time

from werkzeug.security import check_password_hash, generate_password_hash

from . import config

# Checked when the username does not exist, so a miss takes as long as a wrong password (R2).
_DUMMY_HASH = generate_password_hash("timing-equalizer")


def normalize(username):
    return (username or "").strip().lower()[:64]


def locked_for(db, username):
    """Seconds until `username` may try again, or 0 if it is not locked."""
    row = db.execute("SELECT locked_until FROM login_attempts WHERE username = ?", (username,)).fetchone()
    if row and row["locked_until"] and row["locked_until"] > time.time():
        return int(row["locked_until"] - time.time()) + 1
    return 0


def record_failure(db, username):
    now = time.time()
    row = db.execute("SELECT failures, first_failed FROM login_attempts WHERE username = ?", (username,)).fetchone()
    if row is None or row["first_failed"] is None or now - row["first_failed"] > config.LOCKOUT_SECONDS:
        failures, first = 1, now                   # start a new counting window
    else:
        failures, first = row["failures"] + 1, row["first_failed"]
    locked_until = now + config.LOCKOUT_SECONDS if failures >= config.MAX_LOGIN_FAILURES else None
    db.execute("INSERT INTO login_attempts (username, failures, first_failed, locked_until) VALUES (?, ?, ?, ?) "
               "ON CONFLICT(username) DO UPDATE SET failures = excluded.failures, "
               "first_failed = excluded.first_failed, locked_until = excluded.locked_until",
               (username, failures, first, locked_until))
    db.commit()


def clear_failures(db, username):
    db.execute("DELETE FROM login_attempts WHERE username = ?", (username,))
    db.commit()


def verify(db, username, password):
    """Return the user row if the credentials are valid and the account is enabled, else None."""
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user is None:
        check_password_hash(_DUMMY_HASH, password)
        return None
    if not check_password_hash(user["password_hash"], password) or user["disabled"]:
        return None
    return user
