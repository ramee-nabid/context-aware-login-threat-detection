from flask import Flask, render_template, request, jsonify
import ipaddress
import json
from urllib.request import Request, urlopen
from flask import jsonify
import os
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    jsonify
)

from database.db import (
    init_db,
    get_db,
    get_user_by_username,
    verify_password,
    create_user
)

from detection.events import make_event
from detection.engine import analyze_event


app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "university-security-demo-secret-key"
)

init_db()


# Record authentication event
def record_auth(username, success, device_id):

    event = make_event(
        username=username,
        success=success,
        ip_address=request.remote_addr or "unknown",
        device_id=device_id,
        timestamp=datetime.now(timezone.utc).isoformat()
    )

    return analyze_event(event)


# Login required decorator
def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if not session.get("username"):
            flash("Please login first.", "error")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


# Admin required decorator
def admin_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if not session.get("username"):
            flash("Please login first.", "error")
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            flash("Administrator access required.", "error")
            return redirect(url_for("student_home"))

        return function(*args, **kwargs)

    return wrapper


# Home page
@app.route("/")
def index():

    if session.get("username"):

        if session.get("role") == "admin":
            return redirect(url_for("dashboard"))

        return redirect(url_for("student_home"))

    return redirect(url_for("login"))


# Login page
@app.route("/login", methods=["GET", "POST"])
def login():

    if session.get("username"):

        if session.get("role") == "admin":
            return redirect(url_for("dashboard"))

        return redirect(url_for("student_home"))

    if request.method == "POST":

        username = request.form.get(
            "username", ""
        ).strip()[:80]

        password = request.form.get(
            "password", ""
        )

        device_id = request.form.get(
            "device_id", "browser-demo"
        )[:80]

        user = get_user_by_username(username)

        valid = bool(
            user
            and verify_password(
                password,
                user["password_hash"]
            )
        )

        record_auth(
            username or "unknown",
            valid,
            device_id
        )

        if valid:

            session.clear()

            session["username"] = user["username"]
            session["role"] = user["role"]

            if user["role"] == "admin":
                return redirect(url_for("dashboard"))

            flash(
                "Login successful. Authentication event recorded.",
                "success"
            )

            return redirect(url_for("student_home"))

        flash(
            "Login failed. Check your username and password.",
            "error"
        )

    return render_template( "login.html")

# Registration page
@app.route("/register", methods=["GET", "POST"])
def register():

    # If already logged in, go to the correct page
    if session.get("username"):

        if session.get("role") == "admin":
            return redirect(url_for("dashboard"))

        return redirect(url_for("student_home"))

    if request.method == "POST":

        full_name = request.form.get(
            "full_name", ""
        ).strip()[:100]

        username = request.form.get(
            "username", ""
        ).strip()[:80]

        password = request.form.get(
            "password", ""
        )

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        # Check required fields
        if not full_name or not username or not password:
            flash("Please fill in all required fields.", "error")
            return render_template("register.html")

        # Username must contain only letters, numbers or underscores
        if not username.replace("_", "").isalnum():
            flash(
                "Username can contain only letters, numbers and underscores.",
                "error"
            )
            return render_template("register.html")

        # Check password length
        if len(password) < 8:
            flash(
                "Password must contain at least 8 characters.",
                "error"
            )
            return render_template("register.html")

        # Check password confirmation
        if password != confirm_password:
            flash(
                "Passwords do not match.",
                "error"
            )
            return render_template("register.html")

        # Check if username already exists
        existing_user = get_user_by_username(username)

        if existing_user:
            flash(
                "This username is already registered.",
                "error"
            )
            return render_template("register.html")

        # Create the account in SQLite
        created = create_user(
            username,
            full_name,
            password
        )

        if created:
            flash(
                "Registration successful. You can now sign in.",
                "success"
            )
            return redirect(url_for("login"))

        flash(
            "Unable to create account. Please try another username.",
            "error"
        )

    return render_template("register.html")

# Student home
@app.route("/student")
@login_required
def student_home():

    if session.get("role") == "admin":
        return redirect(url_for("dashboard"))

    db = get_db()

    events = db.execute("""
        SELECT *
        FROM auth_events
        WHERE username = ?
        ORDER BY id DESC
        LIMIT 20
    """, (session["username"],)).fetchall()

    db.close()

    return render_template(
        "student.html",
        username=session["username"],
        events=events
    )


# Admin dashboard
@app.route("/dashboard")
@admin_required
def dashboard():

    db = get_db()

    stats = {}

    stats["total_users"] = db.execute("""
        SELECT COUNT(*) AS total FROM users
    """).fetchone()["total"]

    stats["total_events"] = db.execute("""
        SELECT COUNT(*) AS total FROM auth_events
    """).fetchone()["total"]

    stats["failed_logins"] = db.execute("""
        SELECT COUNT(*) AS total
        FROM auth_events WHERE success = 0
    """).fetchone()["total"]

    stats["successful_logins"] = db.execute("""
        SELECT COUNT(*) AS total
        FROM auth_events WHERE success = 1
    """).fetchone()["total"]

    stats["total_incidents"] = db.execute("""
        SELECT COUNT(*) AS total FROM incidents
    """).fetchone()["total"]

    stats["open_incidents"] = db.execute("""
        SELECT COUNT(*) AS total
        FROM incidents WHERE status = 'open'
    """).fetchone()["total"]

    events = db.execute("""
        SELECT *
        FROM auth_events
        ORDER BY id DESC
        LIMIT 100
    """).fetchall()

    incidents = db.execute("""
        SELECT *
        FROM incidents
        ORDER BY id DESC
        LIMIT 100
    """).fetchall()

    db.close()

    return render_template(
        "dashboard.html",
        stats=stats,
        events=events,
        incidents=incidents
    )


# Analyze authentication event API
@app.route("/api/analyze", methods=["POST"])
@login_required
def analyze():

    data = request.get_json(silent=True) or {}

    username = data.get(
        "username",
        session["username"]
    )

    if (
        session.get("role") != "admin"
        and username != session["username"]
    ):
        return jsonify({
            "error": "You cannot analyze another user's account."
        }), 403

    event = make_event(
        username=username,
        success=data.get("success", False),
        ip_address=data.get(
            "ip_address",
            request.remote_addr or "unknown"
        ),
        device_id=data.get(
            "device_id",
            "api-demo"
        ),
        timestamp=data.get(
            "timestamp",
            datetime.now(timezone.utc).isoformat()
        )
    )

    result = analyze_event(event)

    return jsonify(result)


# Logout
@app.route("/logout")
def logout():

    session.clear()

    flash(
        "You have been logged out successfully.",
        "success"
    )

    return redirect(url_for("login"))


@app.route("/api/location")
def get_location():
    import urllib.request
    import json

    try:
        # Detect the public IP and approximate location
        url = "https://ipapi.co/json/"

        request = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0"}
        )

        with urllib.request.urlopen(request, timeout=10) as response:
            data = json.loads(response.read().decode("utf-8"))

        city = data.get("city") or ""
        region = data.get("region") or ""
        country = data.get("country_name") or ""

        location = ", ".join(
            part for part in [city, region, country] if part
        )

        if not location:
            return jsonify({
                "success": False,
                "location": "Location unavailable"
            })

        return jsonify({
            "success": True,
            "location": location,
            "city": city,
            "region": region,
            "country": country,
            "ip": data.get("ip")
        })

    except Exception as e:
        return jsonify({
            "success": False,
            "location": "Unable to detect location",
            "error": str(e)
        })



if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

