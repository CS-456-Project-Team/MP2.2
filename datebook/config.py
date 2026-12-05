"""Security settings. Every value can be overridden with an environment variable of the same name."""
import os


def _int(name, default):
    return int(os.environ.get(name, default))


IDLE_TIMEOUT_SECONDS = _int("IDLE_TIMEOUT_SECONDS", 15 * 60)          # R4: idle timeout
ABSOLUTE_TIMEOUT_SECONDS = _int("ABSOLUTE_TIMEOUT_SECONDS", 8 * 3600)  # R4: absolute lifetime
MAX_LOGIN_FAILURES = _int("MAX_LOGIN_FAILURES", 5)                     # R2: lockout threshold
LOCKOUT_SECONDS = _int("LOCKOUT_SECONDS", 15 * 60)                     # R2: lockout duration
COOKIE_NAME = "datebook_sid"
# Browsers only send Secure cookies over HTTPS (localhost is the exception in most browsers).
# Set COOKIE_SECURE=1 when serving over TLS; the flag is also added automatically on HTTPS requests.
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"
DATABASE = os.environ.get("DATABASE", os.path.join(os.path.dirname(os.path.dirname(__file__)), "datebook.db"))
