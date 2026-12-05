#!/usr/bin/env python3
"""Start Datebook:  python run.py [--port 8000] [--host 127.0.0.1] [--reset]"""
import argparse
import os

from waitress import serve

from datebook import config, create_app


def main():
    ap = argparse.ArgumentParser(description="Run the Datebook web app")
    ap.add_argument("--host", default="127.0.0.1", help="interface to bind (default: localhost only)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--reset", action="store_true", help="delete the database and re-seed the test accounts")
    args = ap.parse_args()

    if args.reset and os.path.exists(config.DATABASE):
        os.remove(config.DATABASE)
        print("Database reset.")
    app = create_app()
    print(f"Datebook running at http://localhost:{args.port}  (Ctrl+C to stop)")
    print("Test accounts: user1 / Passw0rd!user1   user2 / Passw0rd!user2   admin / Passw0rd!admin")
    serve(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
