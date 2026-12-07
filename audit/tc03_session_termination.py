import sys
import re
import time
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from datebook import create_app, config

# Retrieves the CSRF token from the specified page for the given client
def csrf(client, path):
    page = client.get(path).get_data(as_text=True)
    return re.search(
        r'name="csrf_token" value="([^"]+)"', page
    ).group(1)

# Performs a login with the given client and asserts success
def login(client):
    token = csrf(client, "/login")

    response = client.post("/login", data={
        "username": "user1",
        "password": "Passw0rd!user1",
        "csrf_token": token
    })

    assert response.status_code == 302, "Login failed"


results = []
boundaries = []

# Records the result of a check and prints a message indicating pass or fail
def check(description, actual, expected, boundary=False):
    passed = actual == expected
    status = "PASS" if passed else "FAIL"

    print(f"[{status}] {description}")
    print(f"       Expected: {expected}, Actual: {actual}")

    if boundary:
        boundaries.append(passed)
    else:
        results.append(passed)


with tempfile.TemporaryDirectory() as folder:

    app = create_app({
        "DATABASE": str(Path(folder) / "test.db"),
        "TESTING": True
    })

    start = int(time.time())

    print("TC-03: Session termination (R4)")

    with patch("datebook.sessions.time") as clock:

        clock.time.return_value = start

        # Test 1 Logout and reuse of old session token
        print("\nTest 1: Logout")

        client = app.test_client()
        login(client)

        check(
            "Calendar accessible before logout",
            client.get("/calendar").status_code, 200
        )

        old_token = client.get_cookie(
            config.COOKIE_NAME
        ).value

        response = client.post("/logout", data={
            "csrf_token": csrf(client, "/calendar")
        })

        check("Logout redirects", response.status_code, 302)

        # Uses a separate client with the old token
        second_client = app.test_client()
        second_client.set_cookie(config.COOKIE_NAME, old_token)

        check(
            "Old session token rejected",
            second_client.get("/calendar").status_code, 302
        )

        # Test 2 Idle timeout
        print("\nTest 2: Idle timeout")

        client = app.test_client()
        login(client)

        clock.time.return_value = start + 899

        check(
            "Session valid after 899 seconds",
            client.get("/calendar").status_code, 200
        )

        # Previous request refreshed last_seen.
        # Advance another 901 seconds
        clock.time.return_value = start + 1800

        check(
            "Session rejected after 901 seconds of inactivity",
            client.get("/calendar").status_code, 302
        )

        # Test 3 Exact idle timeout boundary
        print("\nTest 3: Exact idle timeout boundary")

        client = app.test_client()
        login(client)

        clock.time.return_value = start + 2700

        check(
            "Session rejected at exactly 900 idle seconds",
            client.get("/calendar").status_code,
            302, boundary=True
        )

        # Test 4 Absolute timeout boundary
        print("\nTest 4: Absolute timeout")

        client = app.test_client()
        login(client)

        created = start + 2700

        # Accesses the calendar every 10 minutes
        # to prevent the idle timeout.
        active = True

        for elapsed in range(600, 28800, 600):
            clock.time.return_value = created + elapsed

            if client.get("/calendar").status_code != 200:
                active = False
                break

        check("Session survives regular activity", active, True)

        clock.time.return_value = created + 28799

        check(
            "Session valid before eight hours",
            client.get("/calendar").status_code, 200
        )

        clock.time.return_value = created + 28800

        check(
            "Session rejected at exactly eight hours",
            client.get("/calendar").status_code,
            302, boundary=True
        )

        clock.time.return_value = created + 28801

        check(
            "Session rejected after eight hours",
            client.get("/calendar").status_code, 302
        )


total = results + boundaries

print(f"\nChecks passed: {sum(total)}/{len(total)}")

if all(total):
    print("R4 VERDICT: PASS")
elif all(results):
    print("R4 VERDICT: PARTIAL (timeout boundary issue)")
else:
    print("R4 VERDICT: FAIL")