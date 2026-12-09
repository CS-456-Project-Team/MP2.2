import sys
import re
import time
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from datebook import create_app


def login(client):
    page = client.get("/login").get_data(as_text=True)

    token = re.search(
        r'name="csrf_token" value="([^"]+)"', page
    ).group(1)

    response = client.post("/login", data={
        "username": "user1",
        "password": "Passw0rd!user1",
        "csrf_token": token
    })

    assert response.status_code == 302, "Login failed"


with tempfile.TemporaryDirectory() as folder:

    app = create_app({
        "DATABASE": str(Path(folder) / "test.db"),
        "TESTING": True
    })

    start = int(time.time())

    print("AB-03: Static resource session refresh")

    with patch("datebook.sessions.time") as clock:

        clock.time.return_value = start

        # Create two independent authenticated sessions.
        client_a = app.test_client()
        client_b = app.test_client()

        login(client_a)
        login(client_b)

        print("\nTest 1: Initial sessions")

        print("Session A calendar:",
              client_a.get("/calendar").status_code)

        print("Session B calendar:",
              client_b.get("/calendar").status_code)

        # Advance time by 10 minutes.
        clock.time.return_value = start + 600

        print("\nTest 2: Static resource request")

        response = client_b.get("/static/style.css")

        print("Stylesheet response:", response.status_code)

        # Advance beyond the original idle timeout.
        clock.time.return_value = start + 901

        print("\nTest 3: Session expiration")

        status_a = client_a.get("/calendar").status_code
        status_b = client_b.get("/calendar").status_code

        print("Session A (no activity):", status_a)
        print("Session B (CSS request):", status_b)

        print()

        if status_a == 302 and status_b == 200:
            print("FINDING: Static resource refreshed idle timeout")
        elif status_a == 302 and status_b == 302:
            print("FINDING: Both sessions expired")
        else:
            print("FINDING: Unexpected behavior; review results")

print("\nAB-03: Assessment completed")