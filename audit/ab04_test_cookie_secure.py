#!/usr/bin/env python3
"""Check that Datebook issues a Secure session cookie over HTTPS.

Usage (PowerShell):
  $env:DATEBOOK_BASE_URL = "https://your-deployment.example"
  $env:DATEBOOK_USERNAME = "test-user"
  $env:DATEBOOK_PASSWORD = "test-password"
  python test_cookie_secure.py

Only run this against a deployment you own or are authorized to test.
"""

import os
import re
import sys
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlparse
from urllib.request import (
    HTTPRedirectHandler,
    HTTPCookieProcessor,
    Request,
    build_opener,
)

COOKIE_NAME = os.getenv("DATEBOOK_COOKIE_NAME", "datebook_sid")
LOGIN_PATH = os.getenv("DATEBOOK_LOGIN_PATH", "/login")


class NoRedirect(HTTPRedirectHandler):
    """Keep the login response so its Set-Cookie header can be inspected."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class CsrfParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.token = None

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "input":
            return
        attrs = dict(attrs)
        if attrs.get("name") == "csrf_token":
            self.token = attrs.get("value")


def open_response(opener, request):
    try:
        response = opener.open(request, timeout=15)
    except HTTPError as exc:
        # A successful login is expected to redirect; preserve its headers/body.
        response = exc
    return response.status, response.headers, response.read().decode("utf-8", "replace")


def main():
    base_url = os.getenv("DATEBOOK_BASE_URL", "").rstrip("/")
    username = os.getenv("DATEBOOK_USERNAME", "")
    password = os.getenv("DATEBOOK_PASSWORD", "")
    if not base_url or not username or not password:
        print("Set DATEBOOK_BASE_URL, DATEBOOK_USERNAME, and DATEBOOK_PASSWORD.")
        return 2

    parsed = urlparse(base_url)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        print("FAIL: DATEBOOK_BASE_URL must be an HTTPS URL to test Secure-cookie delivery.")
        return 1

    login_url = urljoin(base_url + "/", LOGIN_PATH.lstrip("/"))
    opener = build_opener(HTTPCookieProcessor(CookieJar()), NoRedirect())

    try:
        status, _, page = open_response(opener, Request(login_url, headers={"User-Agent": "CookieSecurityAudit/1.0"}))
        if status != 200:
            print(f"FAIL: Login form request returned HTTP {status}.")
            return 1

        parser = CsrfParser()
        parser.feed(page)
        if not parser.token:
            print("FAIL: Could not find the csrf_token input on the login page.")
            return 1

        body = urlencode({
            "username": username,
            "password": password,
            "csrf_token": parser.token,
        }).encode()
        status, headers, _ = open_response(opener, Request(
            login_url,
            data=body,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "CookieSecurityAudit/1.0",
            },
            method="POST",
        ))
        if status not in (302, 303):
            print(f"FAIL: Login did not succeed (HTTP {status}); check test credentials/configuration.")
            return 1

        set_cookie_headers = headers.get_all("Set-Cookie", [])
        session_cookie = next(
            (value for value in set_cookie_headers
             if re.match(rf"\s*{re.escape(COOKIE_NAME)}=", value, re.IGNORECASE)),
            None,
        )
        if not session_cookie:
            print(f"FAIL: Login response did not set the {COOKIE_NAME} cookie.")
            return 1

        flags = {part.strip().split("=", 1)[0].lower() for part in session_cookie.split(";")}
        checks = {
            "Secure": "secure" in flags,
            "HttpOnly": "httponly" in flags,
            "SameSite=Strict": any(
                part.strip().lower() == "samesite=strict"
                for part in session_cookie.split(";")[1:]
            ),
        }
        for label, passed in checks.items():
            print(f"{'PASS' if passed else 'FAIL'}: session cookie has {label}")
        return 0 if all(checks.values()) else 1

    except (URLError, TimeoutError, OSError) as exc:
        print(f"ERROR: Could not reach the HTTPS deployment: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
