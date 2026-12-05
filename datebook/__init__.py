"""
Datebook: a small calendar app demonstrating the Secure Session Management tactic.

Roles: anonymous visitor (public calendar and display preferences), standard user (own private
events only), administrator (account management and the public calendar).
Requirement IDs (R1-R8) refer to SPECIFICATIONS.md.
"""
import calendar
import datetime as dt
import hmac
import time
from functools import wraps

from flask import Flask, abort, g, redirect, render_template, request, url_for

from . import auth, config, db, sessions

LIMITS = {"title": 100, "location": 100, "notes": 1000}
DAY_NAMES = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def create_app(test_config=None):
    app = Flask(__name__)
    app.config["DATABASE"] = config.DATABASE
    if test_config:
        app.config.update(test_config)
    db.init_db(app.config["DATABASE"])
    app.teardown_appcontext(db.close_db)

    # ------------------------------------------------------------------ helpers
    def ensure_session():
        """Give an anonymous visitor a server-side session the first time one is needed."""
        if g.sess is None:
            g.new_token, g.sess = sessions.create(db.get_db())
        return g.sess

    def pref(name):
        return (g.get("sess") or sessions.PREF_DEFAULTS).get(name, sessions.PREF_DEFAULTS[name])

    def flash(message):
        sessions.set_field(db.get_db(), ensure_session()["id_hash"], "flash", message)

    def safe_path(path):
        """Only allow local redirect targets (no open redirect)."""
        if path and path.startswith("/") and not path.startswith("//") and "\\" not in path:
            return path
        return url_for("home")

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def admin_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            if g.user["role"] != "admin":                        # R7: role comes from the DB, never the client
                abort(403)
            return view(*args, **kwargs)
        return wrapped

    def owned_event(event_id):
        """R6: an event is only visible to its owner. Others get 404 so IDs can't be probed."""
        event = db.get_db().execute("SELECT * FROM events WHERE id = ? AND owner_id = ?",
                                    (event_id, g.user["id"])).fetchone()
        if event is None:
            abort(404)
        return event

    def parse_month(value):
        if not value:
            today = dt.date.today()
            return today.year, today.month
        try:
            year, month = (int(part) for part in value.split("-"))
            dt.date(year, month, 1)
        except ValueError:
            abort(400, "The month must look like 2026-12.")
        if not 1900 <= year <= 2200:
            abort(400, "That month is out of range.")
        return year, month

    def month_view(year, month, private_sql=None):
        """Build the grid for one month: public events for everyone, plus the user's own events."""
        first = 0 if pref("week_start") == "mon" else 6
        weeks = calendar.Calendar(firstweekday=first).monthdatescalendar(year, month)
        lo, hi = weeks[0][0].isoformat(), weeks[-1][-1].isoformat()
        conn = db.get_db()
        items = [dict(r, kind="public") for r in conn.execute(
            "SELECT id, title, day, NULL AS start_time FROM public_events WHERE day BETWEEN ? AND ?", (lo, hi))]
        if g.user is not None:
            items += [dict(r, kind="private") for r in conn.execute(
                "SELECT id, title, day, start_time FROM events WHERE owner_id = ? AND day BETWEEN ? AND ?",
                (g.user["id"], lo, hi))]                         # R6: only the session user's rows
        items.sort(key=lambda e: (e["kind"] != "public", e["start_time"] or ""))
        by_day = {}
        for item in items:
            by_day.setdefault(item["day"], []).append(item)
        today = dt.date.today()
        grid = [[{"date": d, "in_month": d.month == month, "today": d == today,
                  "events": by_day.get(d.isoformat(), [])} for d in week] for week in weeks]
        prev_m = dt.date(year, month, 1) - dt.timedelta(days=1)
        next_m = dt.date(year, month, 28) + dt.timedelta(days=4)
        return {"grid": grid, "headers": DAY_NAMES[first:] + DAY_NAMES[:first],
                "label": dt.date(year, month, 1).strftime("%B %Y"),
                "prev": prev_m.strftime("%Y-%m"), "next": next_m.strftime("%Y-%m")}

    def read_event_form(public=False):
        """Validate a submitted event. Returns (values, error message or None)."""
        f = request.form
        v = {"title": f.get("title", "").strip(), "day": f.get("day", "").strip(),
             "start_time": f.get("start_time", "").strip()[:5] or None,
             "end_time": f.get("end_time", "").strip()[:5] or None,
             "location": f.get("location", "").strip(), "notes": f.get("notes", "").strip()}
        if not v["title"]:
            return v, "A title is required."
        for field, limit in LIMITS.items():
            if len(v[field]) > limit:
                return v, f"The {field} can be at most {limit} characters."
        try:
            if len(v["day"]) != 10:
                raise ValueError
            dt.date.fromisoformat(v["day"])
            for t in (v["start_time"], v["end_time"]):
                if t:
                    dt.datetime.strptime(t, "%H:%M")
        except ValueError:
            return v, "Enter a valid date (YYYY-MM-DD) and times (HH:MM)."
        if not public:
            if v["end_time"] and not v["start_time"]:
                return v, "An end time needs a start time."
            if v["start_time"] and v["end_time"] and v["end_time"] <= v["start_time"]:
                return v, "The end time must be after the start time."
        return v, None

    # ------------------------------------------------------------------ request lifecycle
    @app.before_request
    def load_session():
        g.new_token, g.clear_cookie, g.user = None, False, None
        conn = db.get_db()
        g.sess = sessions.load(conn, request.cookies.get(config.COOKIE_NAME))      # R3, R4
        if g.sess and g.sess["user_id"] is not None:
            user = conn.execute("SELECT id, username, role, disabled FROM users WHERE id = ?",
                                (g.sess["user_id"],)).fetchone()
            if user is None or user["disabled"]:
                sessions.destroy(conn, g.sess["id_hash"])
                g.sess = None
            else:
                g.user = user
        if g.sess is None and request.cookies.get(config.COOKIE_NAME):
            g.clear_cookie = True                                # unknown or expired token: drop it
        if request.method == "POST":                             # R8: CSRF check on every state change
            sent = request.form.get("csrf_token", "")
            if g.sess is None or not hmac.compare_digest(sent, g.sess["csrf_token"]):
                abort(400, "Your session expired or the form was invalid. Reload the page and try again.")

    @app.after_request
    def finish(resp):
        secure = config.COOKIE_SECURE or request.is_secure
        if g.get("clear_cookie"):
            resp.delete_cookie(config.COOKIE_NAME, path="/", secure=secure, httponly=True, samesite="Strict")
        if g.get("new_token"):                                   # R3: HttpOnly, SameSite, no Max-Age
            resp.set_cookie(config.COOKIE_NAME, g.new_token, path="/", secure=secure,
                            httponly=True, samesite="Strict")
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Pragma"] = "no-cache"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; script-src 'none'; form-action 'self'; "
                                                   "frame-ancestors 'none'; base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        return resp

    @app.context_processor
    def template_globals():
        def consume_flash():
            if g.get("sess") and g.sess.get("flash"):
                msg, g.sess["flash"] = g.sess["flash"], None
                sessions.set_field(db.get_db(), g.sess["id_hash"], "flash", None)
                return msg
            return None
        return {"current_user": g.get("user"), "csrf_token": lambda: ensure_session()["csrf_token"],
                "pref": pref, "consume_flash": consume_flash,
                "session_fingerprint": lambda: g.sess["id_hash"][:8] if g.get("sess") else "none"}

    @app.template_filter("ts")
    def format_ts(value):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(value))

    @app.template_filter("clock")
    def format_clock(hhmm):
        if not hhmm:
            return ""
        if pref("clock") == "24":
            return hhmm
        hour, minute = int(hhmm[:2]), hhmm[3:5]
        return f"{(hour % 12) or 12}:{minute} {'AM' if hour < 12 else 'PM'}"

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(500)
    def error_page(err):
        code = getattr(err, "code", 500)
        return render_template("error.html", code=code, message=getattr(err, "description", "Server error")), code

    # ------------------------------------------------------------------ anonymous pages
    @app.get("/")
    def home():
        view = month_view(*parse_month(request.args.get("month")))
        return render_template("home.html", logged_out=request.args.get("logged_out") == "1", **view)

    @app.post("/preferences")
    def save_preferences():
        """Anonymous visitors have state too. Preferences survive login because the new session copies them."""
        for name in sessions.PREF_CHOICES:
            if name in request.form:
                sessions.set_field(db.get_db(), g.sess["id_hash"], name, request.form[name])
        return redirect(safe_path(request.form.get("next")))

    # ------------------------------------------------------------------ authentication
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")
        conn = db.get_db()
        username = auth.normalize(request.form.get("username"))
        password = request.form.get("password", "")[:256]
        wait = auth.locked_for(conn, username)
        if wait:                                                 # R2: same rule for real and fake names
            return render_template("login.html", error=f"Too many failed attempts. Try again in "
                                                       f"{(wait + 59) // 60} minute(s).", username=username), 429
        user = auth.verify(conn, username, password)
        if user is None:
            auth.record_failure(conn, username)
            return render_template("login.html", error="Invalid username or password.", username=username), 401
        auth.clear_failures(conn, username)
        prefs = {k: g.sess[k] for k in sessions.PREF_DEFAULTS} if g.sess else None
        if g.sess:                                               # R5: never reuse the pre-login session ID
            sessions.destroy(conn, g.sess["id_hash"])
        g.new_token, g.sess = sessions.create(conn, user_id=user["id"], prefs=prefs)
        g.user = user
        flash(f"Welcome, {user['username']}. You were given a new session ID when you logged in.")
        return redirect(url_for("admin_panel" if user["role"] == "admin" else "my_calendar"))

    @app.post("/logout")
    def logout():
        sessions.destroy(db.get_db(), g.sess["id_hash"])         # R4: the token is dead server-side
        g.sess, g.clear_cookie = None, True
        return redirect(url_for("home", logged_out=1))

    @app.get("/session")
    @login_required
    def session_info():
        return render_template("session.html", sess=g.sess, idle=config.IDLE_TIMEOUT_SECONDS,
                               absolute=config.ABSOLUTE_TIMEOUT_SECONDS)

    # ------------------------------------------------------------------ standard user: own events only
    @app.get("/calendar")
    @login_required
    def my_calendar():
        return render_template("calendar.html", **month_view(*parse_month(request.args.get("month"))))

    @app.get("/events/new")
    @login_required
    def new_event():
        day = request.args.get("day", dt.date.today().isoformat())[:10]
        return render_template("event_form.html", event={"day": day}, event_id=None)

    @app.post("/events")
    @login_required
    def create_event():
        v, error = read_event_form()
        if error:
            return render_template("event_form.html", event=v, event_id=None, error=error), 400
        conn = db.get_db()
        conn.execute("INSERT INTO events (owner_id, title, day, start_time, end_time, location, notes, created_at) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (g.user["id"], v["title"], v["day"], v["start_time"],
                                                         v["end_time"], v["location"], v["notes"], time.time()))
        conn.commit()
        flash("Event added.")
        return redirect(url_for("my_calendar", month=v["day"][:7]))

    @app.get("/events/<int:event_id>")
    @login_required
    def edit_event(event_id):
        return render_template("event_form.html", event=owned_event(event_id), event_id=event_id)

    @app.post("/events/<int:event_id>")
    @login_required
    def update_event(event_id):
        owned_event(event_id)
        v, error = read_event_form()
        if error:
            return render_template("event_form.html", event=v, event_id=event_id, error=error), 400
        conn = db.get_db()
        conn.execute("UPDATE events SET title = ?, day = ?, start_time = ?, end_time = ?, location = ?, notes = ? "
                     "WHERE id = ? AND owner_id = ?", (v["title"], v["day"], v["start_time"], v["end_time"],
                                                       v["location"], v["notes"], event_id, g.user["id"]))
        conn.commit()
        flash("Event updated.")
        return redirect(url_for("my_calendar", month=v["day"][:7]))

    @app.post("/events/<int:event_id>/delete")
    @login_required
    def delete_event(event_id):
        event = owned_event(event_id)
        conn = db.get_db()
        conn.execute("DELETE FROM events WHERE id = ? AND owner_id = ?", (event_id, g.user["id"]))
        conn.commit()
        flash("Event deleted.")
        return redirect(url_for("my_calendar", month=event["day"][:7]))

    # ------------------------------------------------------------------ administrator
    @app.get("/admin")
    @admin_required
    def admin_panel():
        conn = db.get_db()
        users = conn.execute(
            "SELECT u.id, u.username, u.role, u.disabled, "
            "(SELECT COUNT(*) FROM events e WHERE e.owner_id = u.id) AS event_count, "
            "(SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id) AS session_count "
            "FROM users u ORDER BY u.id").fetchall()
        public = conn.execute("SELECT * FROM public_events ORDER BY day").fetchall()
        return render_template("admin.html", users=users, public=public, today=dt.date.today().isoformat())

    def target_user(user_id):
        conn = db.get_db()
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None:
            abort(404)
        if user["id"] == g.user["id"]:
            abort(400, "Administrators cannot disable or sign out their own account from this panel.")
        return conn, user

    @app.post("/admin/users/<int:user_id>/toggle")
    @admin_required
    def admin_toggle_user(user_id):
        conn, user = target_user(user_id)
        disabled = 0 if user["disabled"] else 1
        conn.execute("UPDATE users SET disabled = ? WHERE id = ?", (disabled, user_id))
        conn.commit()
        if disabled:
            sessions.destroy_all_for_user(conn, user_id)         # disabling also ends live sessions
        flash(f"{user['username']} {'disabled and signed out everywhere' if disabled else 're-enabled'}.")
        return redirect(url_for("admin_panel"))

    @app.post("/admin/users/<int:user_id>/revoke")
    @admin_required
    def admin_revoke_sessions(user_id):
        conn, user = target_user(user_id)
        sessions.destroy_all_for_user(conn, user_id)
        flash(f"All sessions for {user['username']} were revoked.")
        return redirect(url_for("admin_panel"))

    @app.post("/admin/public-events")
    @admin_required
    def admin_add_public_event():
        v, error = read_event_form(public=True)
        if error:
            abort(400, error)
        conn = db.get_db()
        conn.execute("INSERT INTO public_events (title, day, created_by) VALUES (?, ?, ?)",
                     (v["title"], v["day"], g.user["id"]))
        conn.commit()
        flash("Public event added. Everyone, including anonymous visitors, can now see it.")
        return redirect(url_for("admin_panel"))

    @app.post("/admin/public-events/<int:public_id>/delete")
    @admin_required
    def admin_delete_public_event(public_id):
        conn = db.get_db()
        if conn.execute("DELETE FROM public_events WHERE id = ?", (public_id,)).rowcount == 0:
            abort(404)
        conn.commit()
        flash("Public event removed.")
        return redirect(url_for("admin_panel"))

    return app
