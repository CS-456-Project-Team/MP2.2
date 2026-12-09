import sys
import re
import time
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from datebook import create_app

# Performs a login attempt with the given client, username, and password
def login(client, username, password):
    # Load the login page and obtain its CSRF token.
    page = client.get("/login").get_data(as_text=True)
    # Extracts the CSRF token from the login page
    token = re.search(
        r'name="csrf_token" value="([^"]+)"', page
    ).group(1)

    # Submit the login form.
    return client.post("/login", data={
        "username": username,
        "password": password,
        "csrf_token": token
    })


results = []

# Records the result of a check and prints a message indicating pass or fail
def check(description, condition):
    results.append(condition)
    print(f"[{'PASS' if condition else 'FAIL'}] {description}")


with tempfile.TemporaryDirectory() as folder:

    app = create_app({
        "DATABASE": str(Path(folder) / "test.db"),
        "TESTING": True
    })

    client = app.test_client()
    unknown_client = app.test_client()

    start = time.time()

    print("TC-02: Login throttling and lockout (R2)")

    # Controls the authentication module's clock.
    with patch("datebook.auth.time") as clock:

        clock.time.return_value = start

        print("\nTest 1: Existing username")

        for attempt in range(1, 6):
            response = login(client, "user1", "WrongPassword")

            check(
                f"Attempt {attempt}: HTTP 401",
                response.status_code == 401
            )

            check(
                "Generic login error",
                "Invalid username or password."
                in response.get_data(as_text=True)
            )

        response = login(client, "user1", "Passw0rd!user1")

        check(
            "Correct password rejected during lockout",
            response.status_code == 429
        )

        print("\nTest 2: Nonexistent username")

        for attempt in range(1, 6):
            response = login(
                unknown_client, "audit_unknown", "WrongPassword"
            )

            check(
                f"Attempt {attempt}: HTTP 401",
                response.status_code == 401
            )

            check(
                "Same generic login error",
                "Invalid username or password."
                in response.get_data(as_text=True)
            )

        response = login(
            unknown_client, "audit_unknown", "WrongPassword"
        )

        check(
            "Nonexistent username also locked",
            response.status_code == 429
        )

        print("\nTest 3: Lockout duration")

        # Simulates 899 seconds passing.
        clock.time.return_value = start + 899

        response = login(client, "user1", "Passw0rd!user1")

        check(
            "Account still locked after 899 seconds",
            response.status_code == 429
        )

        # Simulates 900 seconds passing.
        clock.time.return_value = start + 900

        response = login(client, "user1", "Passw0rd!user1")

        check(
            "Login accepted after 900 seconds",
            response.status_code == 302
        )

        check(
            "Private calendar accessible after login",
            client.get("/calendar").status_code == 200
        )

print(f"\nChecks passed: {sum(results)}/{len(results)}")
print("R2 VERDICT:", "PASS" if all(results) else "FAIL")
# Exits with a status code indicating the overall result of the checks
sys.exit(0 if all(results) else 1)