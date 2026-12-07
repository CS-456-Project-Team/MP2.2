import argparse
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

try:
    from datebook.db import SEED_USERS, init_db
    from werkzeug.security import check_password_hash
except ImportError as exc:
    print(f"Cannot import application dependencies: {exc}")
    print("Run from the project with its dependencies installed and this script in audit/.")
    sys.exit(2)

# Reads the users from the specified SQLite database file
def read_users(path):
    # mode=ro prevents accidentally creating or modifying the inspected database.
    conn = sqlite3.connect(
        path.resolve().as_uri() + "?mode=ro",
        uri=True
    )

    try:
        return dict(
            conn.execute("SELECT username, password_hash FROM users")
        )
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=ROOT / "datebook.db")
    args = parser.parse_args()
    checks = []

    # Initializes the list of checks to track the results of each test
    def report(label, passed):
        checks.append(bool(passed))
        print(f"  [{'PASS' if passed else 'FAIL'}] {label}")

    print("TC-01: Password storage and hashing (R1)")
    try:
        users = read_users(args.database)
        with tempfile.TemporaryDirectory() as tmp:
            fresh_path = Path(tmp) / "fresh.db"
            init_db(str(fresh_path))
            fresh_users = read_users(fresh_path)
    except (sqlite3.Error, OSError) as exc:
        print(f"ERROR: Could not read or initialize a database: {exc}")
        print("Start the application once, or supply --database PATH.")
        return 2
    # Compares the seeded accounts with the existing database
    seeds = {username: password for username, password, _ in SEED_USERS}
    report("All seeded accounts are present", set(seeds).issubset(users))
    salts = []
    # Collects the salts from the stored password hashes for later verification
    for username, password in seeds.items():
        print(f"\nAccount: {username}")
        stored = users.get(username, "")
        parts = stored.split("$")
        method, salt, digest = parts if len(parts) == 3 else ("", "", "")
        fresh = fresh_users.get(username, "")
        fresh_parts = fresh.split("$")
        fresh_salt = fresh_parts[1] if len(fresh_parts) == 3 else ""
        salts.append(salt)
        try:
            correct = bool(stored) and check_password_hash(stored, password)
            incorrect = bool(stored) and not check_password_hash(stored, password + "-wrong")
        except (ValueError, TypeError):
            correct = incorrect = False
        report("Uses scrypt with salt and hash", method.startswith("scrypt:") and bool(salt) and bool(digest))
        report("Plaintext password absent from stored value", bool(stored) and password not in stored)
        report("Salt is present", bool(salt))
        report("Correct password verifies", correct)
        report("Incorrect password rejected", incorrect)
        report("Fresh database generates a different salt", bool(fresh_salt) and bool(salt) and fresh_salt != salt)
        report("Same password produces a different hash", bool(fresh) and bool(stored) and fresh != stored)

    print()
    report("Seeded accounts have unique, non-empty salts", bool(salts) and all(salts) and len(set(salts)) == len(salts))
    extra = set(users) - set(seeds)
    if extra:
        print(f"NOTE: {len(extra)} non-seeded account(s) were not evaluated.")
    print(f"Checks passed: {sum(checks)}/{len(checks)}")
    print("R1 VERDICT:", "PASS (seeded accounts tested)" if all(checks) else "FAIL or requires investigation")
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
