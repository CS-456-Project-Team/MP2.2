# Datebook

A small calendar web app built for CS456 Mini Group Project 2. It shows the **Secure Session Management**
tactic: server-side sessions that connect authentication (signing in) to authorization (who may see and change which
events), across three roles: anonymous visitor, standard user and administrator.

- **URL:** http://localhost:8000
- **Stack:** Python 3.9+, Flask, Waitress, SQLite (file `datebook.db`, created and seeded automatically)
- **Works on:** Windows, macOS (Intel and Apple Silicon) and Linux. No Docker, database server or OS-specific binaries.

## Test accounts

| Username | Password | Role |
|---|---|---|
| `user1` | `Passw0rd!user1` | standard user |
| `user2` | `Passw0rd!user2` | standard user |
| `admin` | `Passw0rd!admin` | administrator |

The database is seeded with private events for each account and a few public events, all in the current month.

## Setup and run (one command)

You need **Python 3.9 or newer** (`python3 --version`, or `py --version` on Windows). Run the command from this folder.
The first run creates a virtual environment in `.venv` and installs the dependencies; later runs start straight away.

**macOS / Linux**
```bash
./setup.sh
```
(If you get "permission denied", run `sh setup.sh`.)

**Windows** (Command Prompt or PowerShell)
```bat
setup.bat
```

Then open **http://localhost:8000**. Stop the server with Ctrl+C.

### Manual setup (any OS)
```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

### Useful options
| Command | Effect |
|---|---|
| `./setup.sh --reset` / `setup.bat --reset` | Delete the database and re-seed the accounts and events |
| `./setup.sh --port 8080` | Use a different port |
| `IDLE_TIMEOUT_SECONDS=60 ./setup.sh` | Shorter idle timeout for testing (Windows: `set IDLE_TIMEOUT_SECONDS=60` first) |

Other settings (environment variables, defaults in brackets): `ABSOLUTE_TIMEOUT_SECONDS` [28800],
`MAX_LOGIN_FAILURES` [5], `LOCKOUT_SECONDS` [900], `COOKIE_SECURE` [0; set to 1 when serving over HTTPS].

## What each role can do

| Role | Can do | Cannot do |
|---|---|---|
| Anonymous visitor | View the public calendar; choose display settings (first day of the week, 12/24-hour clock), which are kept in an anonymous server-side session and carried over at sign-in | Open `/calendar`, `/events/...`, `/session` or `/admin` (redirected to sign-in) |
| Standard user | **View** their private calendar; **create, edit and delete** their own events; view their session details | See or change another user's events (404); any admin operation (403) |
| Administrator | Everything a user can do, plus **disable/enable accounts**, **sign a user out everywhere**, and **publish or remove public events** | Disable or sign out their own account from the panel |

| Route | Method | Access |
|---|---|---|
| `/` | GET | everyone (public calendar, `?month=YYYY-MM`) |
| `/preferences` | POST | everyone |
| `/login` | GET, POST | everyone |
| `/logout` | POST | signed in |
| `/session` | GET | signed in |
| `/calendar` | GET | signed in (own events plus public events) |
| `/events/new` | GET | signed in |
| `/events` | POST | signed in (creates an event owned by the session user) |
| `/events/<id>` | GET, POST | owner of event `<id>` |
| `/events/<id>/delete` | POST | owner of event `<id>` |
| `/admin` | GET | admin |
| `/admin/users/<id>/toggle` | POST | admin |
| `/admin/users/<id>/revoke` | POST | admin |
| `/admin/public-events` | POST | admin |
| `/admin/public-events/<id>/delete` | POST | admin |

## Security design (summary)

The full Quality Attribute Scenarios and requirements are in `SPECIFICATIONS.md` and `SPECIFICATIONS.pdf`.

| ID | Requirement (short) | Where |
|---|---|---|
| R1 | Passwords stored only as salted scrypt hashes | `datebook/db.py`, `datebook/auth.py` |
| R2 | 5 failed sign-ins in 15 min locks that username for 15 min; same error for real and fake usernames | `datebook/auth.py` |
| R3 | 256-bit random session ID in an HttpOnly, SameSite=Strict cookie; only its SHA-256 is stored | `datebook/sessions.py` |
| R4 | Session ended server-side on sign-out, after 15 min idle, and after 8 h total | `datebook/sessions.py`, `logout()` |
| R5 | New session ID issued at sign-in; the pre-login ID stops working | `login()` in `datebook/__init__.py` |
| R6 | Users can only see, edit or delete their own events | `owned_event()`, `month_view()` |
| R7 | Admin operations check the role stored on the server on every request | `admin_required()` |
| R8 | Every POST needs the per-session CSRF token | `load_session()` |

### Running the security tests
`tests/test_security.py` has at least one test per requirement (23 tests).
```bash
.venv/bin/python -m unittest -v          # Windows: .venv\Scripts\python -m unittest -v
```

## Project layout
```
run.py                  start the server (Waitress on 127.0.0.1:8000)
setup.sh / setup.bat    one-command setup and run
requirements.txt        Flask, Waitress
datebook/
  __init__.py           routes, authorization checks, CSRF check, security headers
  sessions.py           server-side session store (create, validate, expire, destroy)
  auth.py               password check and sign-in throttling
  db.py                 SQLite schema and seed data
  config.py             timeouts and limits
  templates/, static/   HTML and CSS (no JavaScript)
tests/test_security.py  tests grouped by requirement
```

## Known limitations
- The app is served over plain HTTP on localhost, so the cookie's `Secure` flag is off by default. A real
  deployment would run behind TLS with `COOKIE_SECURE=1`.
- Lockout is per username, so someone who knows a username can deliberately lock that account for 15 minutes
  (a denial-of-service trade-off accepted to stop password guessing).
- There is no self-registration or password change; accounts are seeded.
- Dates and times are stored as entered, with no time zone conversion.
