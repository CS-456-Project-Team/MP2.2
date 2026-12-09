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


def login(client, username, password):
    response = client.post("/login", data={
        "username": username,
        "password": password,
        "csrf_token": csrf(client, "/login")
    })

    assert response.status_code == 302, "Login failed"


results = []

# Records the result of a check and prints a message indicating pass or fail
def check(description, actual, expected):
    passed = actual == expected
    results.append(passed)

    print(f"[{'PASS' if passed else 'FAIL'}] {description}")
    print(f"       Expected: {expected}, Actual: {actual}")

# Executes the tests for administrator authorization
with tempfile.TemporaryDirectory() as folder:

    db_path = str(Path(folder) / "test.db")

    app = create_app({
        "DATABASE": db_path,
        "TESTING": True
    })

    user = app.test_client()
    admin = app.test_client()
    user2 = app.test_client()

    login(user, "user1", "Passw0rd!user1")
    login(admin, "admin", "Passw0rd!admin")
    login(user2, "user2", "Passw0rd!user2")

    conn = sqlite3.connect(db_path)

    user2_id = conn.execute(
        "SELECT id FROM users WHERE username = 'user2'"
    ).fetchone()[0]

    event_id = conn.execute(
        "SELECT id FROM public_events ORDER BY id"
    ).fetchone()[0]

    # Saves the original public events
    before = conn.execute(
        "SELECT * FROM public_events ORDER BY id"
    ).fetchall()

    print("TC-05: Administrator authorization (R7)")

    # Test 1 Standard user access
    print("\nTest 1: Standard user access")

    token = csrf(user, "/calendar")

    check(
        "Standard user cannot view admin dashboard",
        user.get("/admin").status_code, 403
    )

    operations = [
        (
            "disable an account",
            f"/admin/users/{user2_id}/toggle",
            {}
        ),
        (
            "revoke user sessions",
            f"/admin/users/{user2_id}/revoke",
            {}
        ),
        (
            "create a public event",
            "/admin/public-events",
            {"title": "Audit event", "day": "2026-12-10"}
        ),
        (
            "delete a public event",
            f"/admin/public-events/{event_id}/delete",
            {}
        )
    ]

    for description, path, data in operations:

        response = user.post(path, data={
            **data,
            "csrf_token": token
        })

        check(
            f"Standard user cannot {description}",
            response.status_code, 403
        )

    # Test 2 Verify no unauthorized changes to the database
    print("\nTest 2: Database verification")

    disabled = conn.execute(
        "SELECT disabled FROM users WHERE id = ?",
        (user2_id,)
    ).fetchone()[0]

    check("User 2 remains enabled", disabled, 0)

    after = conn.execute(
        "SELECT * FROM public_events ORDER BY id"
    ).fetchall()

    check("Public events remain unchanged", before == after, True)

    check(
        "User 2's session remains valid",
        user2.get("/calendar").status_code, 200
    )

    # Test 3 Administrator access
    print("\nTest 3: Administrator access")

    check(
        "Administrator can view admin dashboard",
        admin.get("/admin").status_code, 200
    )

    token = csrf(admin, "/admin")

    for description, path, data in operations:

        response = admin.post(path, data={
            **data,
            "csrf_token": token
        })

        check(
            f"Administrator can {description}",
            response.status_code, 302
        )

    # Test 4 Verify server-side role checks
    print("\nTest 4: Server-side role verification")

    conn.execute(
        "UPDATE users SET role = 'user' WHERE username = 'admin'"
    )
    conn.commit()

    check(
        "Former administrator loses access immediately",
        admin.get("/admin").status_code, 403
    )

    conn.close()


print(f"\nChecks passed: {sum(results)}/{len(results)}")
print("R7 VERDICT:", "PASS" if all(results) else "FAIL")

sys.exit(0 if all(results) else 1)