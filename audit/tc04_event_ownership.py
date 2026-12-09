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

# Performs a login with the given client, username, password and asserts success
def login(client, username, password):
    token = csrf(client, "/login")

    response = client.post("/login", data={
        "username": username,
        "password": password,
        "csrf_token": token
    })

    assert response.status_code == 302, "Login failed"

# Executes a SQL query against the specified database and returns the result rows
def query(db_path, sql, args=()):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    return rows


results = []

# Records the result of a check and prints a message indicating pass or fail
def check(description, actual, expected):
    passed = actual == expected
    results.append(passed)

    print(f"[{'PASS' if passed else 'FAIL'}] {description}")
    print(f"       Expected: {expected}, Actual: {actual}")


with tempfile.TemporaryDirectory() as folder:

    db_path = str(Path(folder) / "test.db")

    app = create_app({
        "DATABASE": db_path,
        "TESTING": True
    })

    user1 = app.test_client()
    user2 = app.test_client()

    login(user1, "user1", "Passw0rd!user1")
    login(user2, "user2", "Passw0rd!user2")

    # Retrieves one private event belonging to each user.
    sql = """
        SELECT e.* FROM events e
        JOIN users u ON u.id = e.owner_id
        WHERE u.username = ?
        ORDER BY e.id
    """
    # Executes the SQL query to retrieve the events for each user.
    own = query(db_path, sql, ("user1",))[0]
    other = query(db_path, sql, ("user2",))[0]

    own_id = own["id"]
    other_id = other["id"]

    print("TC-04: Private event ownership (R6)")
    print(f"User 1 event ID: {own_id}")
    print(f"User 2 event ID: {other_id}")
    
    print("\nTest 1: Authorized access")

    check(
        "User 2 can view their own event",
        user2.get(f"/events/{other_id}").status_code,
        200
    )

    check(
        "User 1 can view their own event",
        user1.get(f"/events/{own_id}").status_code,
        200
    )

    print("\nTest 2: Unauthorized viewing")

    month = other["day"][:7]
    # Retrieves the month of the other user's event for the calendar query
    page = user1.get(
        f"/calendar?month={month}"
    ).get_data(as_text=True)

    check(
        "User 2's private event is absent from User 1's calendar",
        other["title"] not in page,
        True
    )

    check(
        "User 1 cannot directly view User 2's event",
        user1.get(f"/events/{other_id}").status_code,
        404
    )

    print("\nTest 3: Unauthorized modification")

    token = csrf(user1, "/calendar")
    # Retrieves the CSRF token for the calendar page to perform 
    # the unauthorized modification attempts
    response = user1.post(f"/events/{other_id}", data={
        "title": "Unauthorized change",
        "day": other["day"],
        "csrf_token": token
    })

    check(
        "User 1 cannot update User 2's event",
        response.status_code,
        404
    )

    response = user1.post(
        f"/events/{other_id}/delete",
        data={"csrf_token": token}
    )

    check(
        "User 1 cannot delete User 2's event",
        response.status_code,
        404
    )

    print("\nTest 4: Database verification")
    # Retrieves the event from the database after the unauthorized
    # modification attempts to verify it remains unchanged
    after = query(
        db_path,
        "SELECT * FROM events WHERE id = ?",
        (other_id,)
    )

    check(
        "User 2's event remains unchanged",
        len(after) == 1 and dict(after[0]) == dict(other),
        True
    )

    check(
        "User 2 can still access their event",
        user2.get(f"/events/{other_id}").status_code,
        200
    )


print(f"\nChecks passed: {sum(results)}/{len(results)}")
print("R6 VERDICT:", "PASS" if all(results) else "FAIL")

sys.exit(0 if all(results) else 1)