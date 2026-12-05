# Datebook: Security Specifications

**Team name:** teamdev

**Team members:** Wyatt A. Wright, Mitchel Mata, Landon Holland, Josh Luka

**GitHub repository:** https://github.com/landonholl/cs456-calendar-webapp

Datebook is a small calendar application. Anonymous visitors can view a public calendar and choose display settings;
standard users keep a private calendar of their own events; an administrator manages accounts and publishes public
events. All three states are tracked with server-side sessions, which connect the authentication module (sign-in) to
the authorization module (event ownership and role checks).

## Quality Attribute Scenarios

### QAS 1: Stolen, planted or leftover session ID

| QAS Component | Description |
|---|---|
| **Source** | An outside attacker who has a victim's session ID, either because they planted a known ID in the victim's browser before sign-in (session fixation) or because they copied it from a shared lab computer after the victim signed out or walked away. |
| **Stimulus** | The attacker sends requests for signed-in pages (`/calendar`, `/events/<id>`, `/admin`) using that session ID. |
| **Environment** | Normal operation; the app is running at http://localhost:8000 and the victim has signed in at least once. |
| **Artifact** | Session management module: token generation, server-side session store and session cookie (`datebook/sessions.py`). |
| **Response** | The server does not accept the ID, treats the request as anonymous, redirects to the sign-in page and shows no private events. |
| **Response Measure** | 100% of requests carrying a pre-login session ID, a signed-out session ID, a session idle for more than 15 minutes or a session older than 8 hours are rejected; every session ID has at least 256 bits of randomness; 0 private events are disclosed. |

### QAS 2: Reading or changing someone else's calendar

| QAS Component | Description |
|---|---|
| **Source** | A curious or malicious signed-in standard user (for example `user1`). |
| **Stimulus** | The user edits the event ID in a URL or form to view, edit or delete another user's private event, or sends requests to administrator operations (disable an account, sign a user out everywhere, publish a public event). |
| **Environment** | Normal operation; the attacker holds a valid, unexpired session. |
| **Artifact** | Authorization checks in the event and admin request handlers (`datebook/__init__.py`). |
| **Response** | The request is refused: another user's events respond as if they do not exist (404) and admin operations respond with 403. Nothing is read or changed. |
| **Response Measure** | 0 cross-user reads, edits or deletes succeed; another user's private event titles appear on 0 pages; 100% of admin routes return 403 to non-admin sessions; the role used for the decision is loaded from the server-side database on every request. |

### QAS 3: Automated password guessing

| QAS Component | Description |
|---|---|
| **Source** | An outside attacker running a script. |
| **Stimulus** | The script submits many username and password guesses to `/login`. |
| **Environment** | Normal operation. |
| **Artifact** | Authentication module: sign-in handler, credential store and failed-attempt tracker (`datebook/auth.py`, `datebook/db.py`). |
| **Response** | Every failure returns the same generic message; after repeated failures the username is temporarily locked; stored passwords cannot be recovered even if the database file is copied. |
| **Response Measure** | At most 5 password guesses per username per 15 minutes; an identical error message for existing and non-existing usernames; 0 plaintext passwords in the database. |

### QAS 4: Forged request from another website

| QAS Component | Description |
|---|---|
| **Source** | A malicious third-party web page opened by a signed-in user. |
| **Stimulus** | The page silently submits a form to Datebook (for example, delete the user's events, or, if the victim is the admin, publish a fake public event or disable an account). |
| **Environment** | Normal operation; the victim has a valid session in the same browser. |
| **Artifact** | Request validation for all state-changing requests (`load_session()` in `datebook/__init__.py`) and the session cookie. |
| **Response** | The forged request is rejected before any handler runs, and no data changes. |
| **Response Measure** | 100% of POST requests without the correct per-session CSRF token are rejected with HTTP 400; they cause 0 changes. |

## Security Requirements

| ID | Requirement | Source QAS |
|---|---|---|
| R1 | The system shall store user passwords only as salted scrypt hashes, never as plaintext or reversible encryption. | QAS 3 |
| R2 | The system shall lock a username for 15 minutes after 5 failed sign-in attempts within 15 minutes, and shall apply the same lockout and the same error message whether or not the username exists. | QAS 3 |
| R3 | The system shall generate each session ID with a cryptographically secure random generator providing at least 256 bits of entropy, send it only in a cookie flagged HttpOnly and SameSite=Strict, and store only its SHA-256 hash on the server. | QAS 1 |
| R4 | The system shall invalidate a session on the server when the user signs out, after 15 minutes without activity, and 8 hours after it was created, whichever comes first. | QAS 1 |
| R5 | The system shall issue a new session ID on successful sign-in and invalidate the session ID used before sign-in. | QAS 1 |
| R6 | The system shall show, update or delete a private event only when the event's owner is the user linked to the current session, and shall respond with 404 otherwise. | QAS 2 |
| R7 | The system shall allow administrator operations (account management and public events) only when the role stored on the server for the session's user is `admin`, checked on every request, and shall respond with 403 otherwise. | QAS 2 |
| R8 | The system shall reject with HTTP 400 every state-changing (POST) request that does not carry the CSRF token bound to the current server-side session. | QAS 4 |

## Where each requirement is enforced

| ID | Enforcement in the architecture | Verified by (`tests/test_security.py`) |
|---|---|---|
| R1 | `db.init_db()` hashes seed passwords with Werkzeug's `generate_password_hash` (scrypt with a random salt); `auth.verify()` compares with `check_password_hash`. | `R1PasswordStorage` |
| R2 | `auth.locked_for()`, `auth.record_failure()` and the `login_attempts` table count failures per username, including names that do not exist. Unknown names are still checked against a dummy hash so they take the same time. | `R2LoginThrottling` |
| R3 | `sessions.create()` uses `secrets.token_urlsafe(32)` and stores `sha256(token)`; the after-request hook `finish()` sets the cookie with `HttpOnly` and `SameSite=Strict`, plus `Secure` over HTTPS. Session IDs never appear in URLs. | `R3SessionToken` |
| R4 | `sessions.load()` deletes and rejects any session past the idle or absolute limit on every request; `logout()` deletes the session row and clears the cookie. | `R4SessionTermination` |
| R5 | `login()` destroys the pre-login (anonymous) session and calls `sessions.create()` for a fresh ID, copying over only the display settings. | `R5SessionFixation` |
| R6 | `owned_event()` selects the event with `WHERE id = ? AND owner_id = ?` using the session's user ID; every update and delete repeats the owner condition; `month_view()` only loads the session user's private events. | `R6OwnershipChecks` |
| R7 | `admin_required()` checks the role loaded from the `users` table in `load_session()`, never a value sent by the client. Disabling an account also deletes all of that user's sessions. | `R7AdminAuthorization` |
| R8 | `load_session()` (before-request hook) compares the submitted `csrf_token` with the session's token using a constant-time comparison before any POST handler runs. | `R8CSRF` |

All tests can be run with `python -m unittest -v` from the project folder (see README.md).
