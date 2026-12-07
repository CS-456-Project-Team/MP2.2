import sys
import re
import sqlite3
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from datebook import create_app

# Retrieves the CSRF token from the specified page for the given client
def csrf(client, path):
    page = client.get(path).get_data(as_text=True)

    return re.search(
        r'name="csrf_token" value="([^"]+)"', page
    ).group(1)


results = []

# Records the result of a check and prints a message indicating pass or fail
def check(description, actual, expected):
    passed = actual == expected
    results.append(passed)

    print(f"[{'PASS' if passed else 'FAIL'}] {description}")
    print(f"       Expected: {expected}, Actual: {actual}")

# Executes the tests for malformed CSRF tokens
with tempfile.TemporaryDirectory() as folder:

    db_path = str(Path(folder) / "test.db")

    app = create_app({
        "DATABASE": db_path,
        "TESTING": True,
        "PROPAGATE_EXCEPTIONS": False
    })

    client = app.test_client()

    # Log in as a standard user
    response = client.post("/login", data={
        "username": "user1",
        "password": "Passw0rd!user1",
        "csrf_token": csrf(client, "/login")
    })

    assert response.status_code == 302, "Login failed"

    event = {
        "title": "AB01 Audit Event",
        "day": "2026-12-10"
    }

    print("AB-01: Malformed CSRF token")

    # Test 1 Missing token
    response = client.post("/events", data=event)

    check(
        "Missing token rejected",
        response.status_code, 400
    )

    # Test 2 Incorrect ASCII token
    response = client.post("/events", data={
        **event,
        "csrf_token": "invalid"
    })

    check(
        "Incorrect ASCII token rejected",
        response.status_code, 400
    )

    # Test 3 Incorrect non-ASCII token
    response = client.post("/events", data={
        **event,
        "csrf_token": "\u00e9"
    })

    check(
        "Non-ASCII token handled correctly",
        response.status_code, 400
    )

    # Test 4 Verify no unauthorized event was created
    conn = sqlite3.connect(db_path)

    count = conn.execute(
        "SELECT COUNT(*) FROM events WHERE title = ?",
        (event["title"],)
    ).fetchone()[0]

    check("No unauthorized event created", count, 0)

    # Test 5 Submit a valid token
    response = client.post("/events", data={
        **event,
        "csrf_token": csrf(client, "/calendar")
    })

    check(
        "Valid token accepted",
        response.status_code, 302
    )

    # Test 6 Confirm the legitimate event was created
    count = conn.execute(
        "SELECT COUNT(*) FROM events WHERE title = ?",
        (event["title"],)
    ).fetchone()[0]

    check("Authorized event created", count, 1)

    conn.close()


print(f"\nChecks passed: {sum(results)}/{len(results)}")

if all(results):
    print("AB-01 VERDICT: PASS - Defense held")
else:
    print("AB-01 VERDICT: FAIL - Unexpected behavior detected")