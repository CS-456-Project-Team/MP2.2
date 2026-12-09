import sys
import time
import sqlite3
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from datebook import create_app, config


def count_sessions(db_path):
    conn = sqlite3.connect(db_path)

    count = conn.execute(
        "SELECT COUNT(*) FROM sessions WHERE user_id IS NULL"
    ).fetchone()[0]

    conn.close()
    return count


def show_count(description, db_path):
    count = count_sessions(db_path)
    print(f"{description}: {count}")


with tempfile.TemporaryDirectory() as folder:

    db_path = str(Path(folder) / "test.db")

    app = create_app({
        "DATABASE": db_path,
        "TESTING": True
    })

    print("AB-02: Anonymous session creation")

    start = int(time.time())

    with patch("datebook.sessions.time") as clock:

        clock.time.return_value = start

        print("\nTest 1: Initial database")

        show_count("Initial anonymous sessions", db_path)

        print("\nTest 2: Session creation and reuse")

        visitor1 = app.test_client()
        visitor1.get("/")

        show_count("After visitor 1", db_path)

        visitor1.get("/")

        show_count("After visitor 1 returns", db_path)

        print("\nTest 3: Independent visitors")

        visitor2 = app.test_client()
        visitor2.get("/")

        show_count("After visitor 2", db_path)

        visitor3 = app.test_client()
        visitor3.get("/")

        show_count("After visitor 3", db_path)

        print("\nTest 4: Expired session cleanup")

        clock.time.return_value = (
            start + config.IDLE_TIMEOUT_SECONDS + 1
        )

        visitor4 = app.test_client()
        visitor4.get("/")

        show_count("After expired session cleanup", db_path)

print("\nAB-02: Assessment completed")