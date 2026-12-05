"""
Tests for each security requirement in SPECIFICATIONS.md (R1-R8).
Run from the project folder:  python -m unittest -v
"""
import os
import re
import shutil
import sqlite3
import tempfile
import time
import unittest

from datebook import config, create_app

PASSWORDS = {"user1": "Passw0rd!user1", "user2": "Passw0rd!user2", "admin": "Passw0rd!admin"}
SECRET_TITLE = "Private: therapy appointment"          # one of user2's seeded events


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, "test.db")
        self.app = create_app({"DATABASE": self.db_path, "TESTING": True})
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sql(self, query, args=()):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(query, args).fetchall()
        conn.commit()
        conn.close()
        return rows

    def csrf(self, client=None, path="/"):
        html = (client or self.client).get(path).get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

    def login(self, username, password=None, client=None):
        client = client or self.client
        token = self.csrf(client, "/login")
        return client.post("/login", data={"username": username, "password": password or PASSWORDS[username],
                                           "csrf_token": token})

    def sid(self, client=None):
        cookie = (client or self.client).get_cookie(config.COOKIE_NAME)
        return cookie.value if cookie else None

    def event_of(self, username):
        return self.sql("SELECT e.* FROM events e JOIN users u ON u.id = e.owner_id WHERE u.username = ? "
                        "ORDER BY e.id", (username,))[0]

    def user_id(self, username):
        return self.sql("SELECT id FROM users WHERE username = ?", (username,))[0]["id"]


class R1PasswordStorage(Base):
    def test_passwords_are_salted_scrypt_hashes(self):
        rows = self.sql("SELECT username, password_hash FROM users")
        for row in rows:
            self.assertNotIn(PASSWORDS[row["username"]], row["password_hash"])
            self.assertTrue(row["password_hash"].startswith("scrypt:"))
        self.assertEqual(len({r["password_hash"] for r in rows}), len(rows))


class R2LoginThrottling(Base):
    def test_same_error_for_unknown_user_and_wrong_password(self):
        a = self.login("user1", "wrong").get_data(as_text=True)
        b = self.login("nobody", "wrong").get_data(as_text=True)
        self.assertIn("Invalid username or password.", a)
        self.assertIn("Invalid username or password.", b)

    def test_lockout_after_max_failures_even_with_correct_password(self):
        for _ in range(config.MAX_LOGIN_FAILURES):
            self.assertEqual(self.login("user1", "wrong").status_code, 401)
        self.assertEqual(self.login("user1").status_code, 429)         # correct password, but locked
        self.assertEqual(self.client.get("/calendar").status_code, 302)

    def test_lockout_applies_to_nonexistent_names_too(self):
        for _ in range(config.MAX_LOGIN_FAILURES):
            self.login("ghost", "wrong")
        self.assertEqual(self.login("ghost", "wrong").status_code, 429)


class R3SessionToken(Base):
    def test_cookie_flags_and_entropy(self):
        r = self.client.get("/login")
        header = next(h for h in r.headers.getlist("Set-Cookie") if h.startswith(config.COOKIE_NAME + "="))
        self.assertIn("HttpOnly", header)
        self.assertIn("SameSite=Strict", header)
        self.assertNotIn("Expires", header)                       # browser-session cookie
        self.assertGreaterEqual(len(self.sid()), 43)              # 32 random bytes, base64url

    def test_raw_token_is_never_stored(self):
        self.login("user1")
        stored = [r["id_hash"] for r in self.sql("SELECT id_hash FROM sessions")]
        self.assertNotIn(self.sid(), stored)

    def test_forged_token_is_rejected(self):
        self.client.set_cookie(config.COOKIE_NAME, "A" * 43)
        self.assertEqual(self.client.get("/calendar").status_code, 302)


class R4SessionTermination(Base):
    def test_old_token_dead_after_logout(self):
        self.login("user1")
        old = self.sid()
        self.client.post("/logout", data={"csrf_token": self.csrf(path="/calendar")})
        attacker = self.app.test_client()
        attacker.set_cookie(config.COOKIE_NAME, old)
        self.assertEqual(attacker.get("/calendar").status_code, 302)

    def test_idle_timeout(self):
        self.login("user1")
        self.sql("UPDATE sessions SET last_seen = ?", (time.time() - config.IDLE_TIMEOUT_SECONDS - 1,))
        self.assertEqual(self.client.get("/calendar").status_code, 302)

    def test_absolute_timeout_even_when_active(self):
        self.login("user1")
        self.sql("UPDATE sessions SET created_at = ?", (time.time() - config.ABSOLUTE_TIMEOUT_SECONDS - 1,))
        self.assertEqual(self.client.get("/calendar").status_code, 302)


class R5SessionFixation(Base):
    def test_session_id_rotates_on_login(self):
        self.client.get("/login")
        before = self.sid()
        self.login("user1")
        self.assertNotEqual(before, self.sid())
        planted = self.app.test_client()                          # attacker who planted the pre-login ID
        planted.set_cookie(config.COOKIE_NAME, before)
        self.assertEqual(planted.get("/calendar").status_code, 302)

    def test_anonymous_preferences_survive_rotation(self):
        token = self.csrf(path="/")
        self.client.post("/preferences", data={"week_start": "mon", "clock": "24", "csrf_token": token, "next": "/"})
        before = self.sid()
        self.login("user1")
        self.assertNotEqual(before, self.sid())
        row = self.sql("SELECT week_start, clock FROM sessions WHERE user_id = ?", (self.user_id("user1"),))[0]
        self.assertEqual((row["week_start"], row["clock"]), ("mon", "24"))


class R6OwnershipChecks(Base):
    def test_anonymous_cannot_reach_protected_pages(self):
        event = self.event_of("user1")["id"]
        for path in ("/calendar", "/session", "/admin", "/events/new", f"/events/{event}"):
            self.assertEqual(self.client.get(path).status_code, 302, path)

    def test_private_events_not_shown_to_others(self):
        html = self.client.get("/").get_data(as_text=True)          # anonymous public calendar
        self.assertIn("Campus closed", html)
        self.assertNotIn(SECRET_TITLE, html)
        self.login("user1")
        self.assertNotIn(SECRET_TITLE, self.client.get("/calendar").get_data(as_text=True))

    def test_user_cannot_read_update_or_delete_another_users_event(self):
        victim = self.event_of("user2")
        self.login("user1")
        token = self.csrf(path="/calendar")
        form = {"title": "pwned", "day": victim["day"], "csrf_token": token}
        self.assertEqual(self.client.get(f"/events/{victim['id']}").status_code, 404)
        self.assertEqual(self.client.post(f"/events/{victim['id']}", data=form).status_code, 404)
        self.assertEqual(self.client.post(f"/events/{victim['id']}/delete", data={"csrf_token": token}).status_code, 404)
        self.assertEqual(self.sql("SELECT title FROM events WHERE id = ?", (victim["id"],))[0]["title"], victim["title"])

    def test_user_can_manage_own_events(self):
        own = self.event_of("user1")
        self.login("user1")
        token = self.csrf(path="/calendar")
        self.assertEqual(self.client.get(f"/events/{own['id']}").status_code, 200)
        self.client.post(f"/events/{own['id']}", data={"title": "edited", "day": own["day"], "csrf_token": token})
        self.assertEqual(self.sql("SELECT title FROM events WHERE id = ?", (own["id"],))[0]["title"], "edited")
        r = self.client.post("/events", data={"title": "new one", "day": own["day"], "start_time": "10:00",
                                              "end_time": "11:00", "csrf_token": token})
        self.assertEqual(r.status_code, 302)
        owner = self.sql("SELECT owner_id FROM events WHERE title = 'new one'")[0]["owner_id"]
        self.assertEqual(owner, self.user_id("user1"))

    def test_event_html_is_escaped(self):
        self.login("user1")
        token = self.csrf(path="/calendar")
        day = self.event_of("user1")["day"]
        self.client.post("/events", data={"title": "<script>alert(1)</script>", "day": day, "csrf_token": token})
        html = self.client.get(f"/calendar?month={day[:7]}").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)


class R7AdminAuthorization(Base):
    def test_standard_user_gets_403_on_admin_operations(self):
        self.login("user1")
        token = self.csrf(path="/calendar")
        user2 = self.user_id("user2")
        self.assertEqual(self.client.get("/admin").status_code, 403)
        self.assertEqual(self.client.post(f"/admin/users/{user2}/toggle", data={"csrf_token": token}).status_code, 403)
        self.assertEqual(self.client.post(f"/admin/users/{user2}/revoke", data={"csrf_token": token}).status_code, 403)
        r = self.client.post("/admin/public-events", data={"title": "fake", "day": "2030-01-01", "csrf_token": token})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.sql("SELECT disabled FROM users WHERE id = ?", (user2,))[0]["disabled"], 0)
        self.assertEqual(self.sql("SELECT COUNT(*) AS n FROM public_events WHERE title = 'fake'")[0]["n"], 0)

    def test_admin_disable_ends_live_sessions(self):
        victim = self.app.test_client()
        self.login("user2", client=victim)
        self.assertEqual(victim.get("/calendar").status_code, 200)
        self.login("admin")
        self.client.post(f"/admin/users/{self.user_id('user2')}/toggle", data={"csrf_token": self.csrf(path="/admin")})
        self.assertEqual(victim.get("/calendar").status_code, 302)
        self.assertEqual(self.login("user2", client=victim).status_code, 401)

    def test_admin_publishes_public_event(self):
        self.login("admin")
        day = self.event_of("user1")["day"]
        self.client.post("/admin/public-events", data={"title": "Snow day", "day": day,
                                                       "csrf_token": self.csrf(path="/admin")})
        anonymous = self.app.test_client()
        self.assertIn("Snow day", anonymous.get(f"/?month={day[:7]}").get_data(as_text=True))


class R8CSRF(Base):
    def test_post_without_or_with_wrong_token_is_rejected(self):
        self.login("user1")
        day = self.event_of("user1")["day"]
        self.assertEqual(self.client.post("/events", data={"title": "x", "day": day}).status_code, 400)
        self.assertEqual(self.client.post("/events", data={"title": "x", "day": day,
                                                           "csrf_token": "guess"}).status_code, 400)
        self.assertEqual(self.sql("SELECT COUNT(*) AS n FROM events WHERE title = 'x'")[0]["n"], 0)

    def test_token_from_another_session_is_rejected(self):
        foreign = self.csrf(self.app.test_client(), "/login")
        self.login("user1")
        self.assertEqual(self.client.post("/events", data={"title": "x", "day": "2030-01-01",
                                                           "csrf_token": foreign}).status_code, 400)


class InputValidation(Base):
    def test_bad_month_and_bad_event_are_rejected(self):
        self.assertEqual(self.client.get("/?month=13-2026").status_code, 400)
        self.login("user1")
        token = self.csrf(path="/calendar")
        r = self.client.post("/events", data={"title": "x", "day": "2030-01-01", "start_time": "11:00",
                                              "end_time": "10:00", "csrf_token": token})
        self.assertEqual(r.status_code, 400)


if __name__ == "__main__":
    unittest.main()
