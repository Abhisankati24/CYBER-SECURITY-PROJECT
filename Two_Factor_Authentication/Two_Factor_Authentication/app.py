import os
from functools import wraps
from datetime import datetime, timezone
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, session
)
from flask_wtf.csrf import CSRFProtect, CSRFError
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import Config
from database import get_db_connection, init_db, log_security_event
from security_utils import (
    validate_registration_input,
    hash_password,
    verify_password,
    generate_totp_secret,
    generate_totp_uri,
    generate_qr_base64,
    verify_totp_with_replay_protection,
    is_account_locked,
    calculate_lockout_timestamp,
    MAX_FAILED_ATTEMPTS,
)

csrf = CSRFProtect()
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "60 per hour"],
    storage_uri="memory://"
)

def create_app(test_config=None):
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static"
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    csrf.init_app(app)
    limiter.init_app(app)

    with app.app_context():
        init_db(app.config["DATABASE_PATH"])

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        flash("Security token expired or invalid (CSRF protection). Please try again.", "danger")
        return redirect(url_for("login"))

    @app.errorhandler(429)
    def handle_rate_limit(e):
        flash("Too many requests detected. Please wait a minute before trying again.", "danger")
        return render_template("login.html"), 429

    def login_required(view_func):
        @wraps(view_func)
        def wrapped_view(*args, **kwargs):
            if not session.get("user_id") or not session.get("authenticated"):
                flash("Unauthorized access blocked. Please log in first.", "warning")
                return redirect(url_for("login"))
            return view_func(*args, **kwargs)
        return wrapped_view

    @app.route("/")
    def index():
        if session.get("user_id") and session.get("authenticated"):
            return redirect(url_for("dashboard"))
        return render_template("index.html")

    @app.route("/register", methods=["GET", "POST"])
    @limiter.limit("15 per hour")
    def register():
        if session.get("user_id") and session.get("authenticated"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            errors = validate_registration_input(full_name, email, password, confirm_password)
            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template("register.html", full_name=full_name, email=email), 400

            db_path = app.config["DATABASE_PATH"]
            conn = get_db_connection(db_path)
            existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
            if existing:
                conn.close()
                flash("An account with this email already exists. Please log in.", "danger")
                return render_template("register.html", full_name=full_name, email=email), 409

            pw_hash = hash_password(password)
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

            cursor = conn.execute(
                """
                INSERT INTO users (full_name, email, password_hash, is_2fa_enabled, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                (full_name, email, pw_hash, now_iso)
            )
            new_user_id = cursor.lastrowid
            conn.commit()
            conn.close()

            log_security_event(
                "USER_REGISTERED", "SUCCESS",
                email=email, user_id=new_user_id,
                ip_address=request.remote_addr or "127.0.0.1",
                details="New user account created with bcrypt password hash.",
                db_path=db_path
            )

            flash("Registration successful! Please log in with your credentials.", "success")
            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("10 per minute")
    def login():
        if session.get("user_id") and session.get("authenticated"):
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            db_path = app.config["DATABASE_PATH"]
            ip_addr = request.remote_addr or "127.0.0.1"

            if not email or not password:
                flash("Please enter both your email address and password.", "danger")
                return render_template("login.html", email=email), 400

            conn = get_db_connection(db_path)
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

            if not user:
                conn.close()
                log_security_event(
                    "LOGIN_ATTEMPT", "FAILED",
                    email=email, ip_address=ip_addr,
                    details="Login failed: non-existent email.",
                    db_path=db_path
                )
                flash("Invalid email or password.", "danger")
                return render_template("login.html", email=email), 401

            locked, remaining_sec = is_account_locked(user["locked_until"])
            if locked:
                conn.close()
                log_security_event(
                    "LOGIN_BLOCKED_LOCKOUT", "BLOCKED",
                    email=email, user_id=user["id"], ip_address=ip_addr,
                    details=f"Account temporarily locked ({remaining_sec}s remaining).",
                    db_path=db_path
                )
                flash(f"Account temporarily locked due to repeated failed attempts. Try again in {remaining_sec} seconds.", "danger")
                return render_template("login.html", email=email), 423

            if not verify_password(password, user["password_hash"]):
                new_failures = user["failed_login_attempts"] + 1
                if new_failures >= MAX_FAILED_ATTEMPTS:
                    locked_until = calculate_lockout_timestamp()
                    conn.execute(
                        "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?",
                        (new_failures, locked_until, user["id"])
                    )
                    conn.commit()
                    conn.close()
                    log_security_event(
                        "ACCOUNT_LOCKED", "ALERT",
                        email=email, user_id=user["id"], ip_address=ip_addr,
                        details=f"Account locked after {new_failures} consecutive failed password attempts.",
                        db_path=db_path
                    )
                    flash("Too many failed login attempts. Your account has been locked for 5 minutes.", "danger")
                    return render_template("login.html", email=email), 423
                else:
                    conn.execute(
                        "UPDATE users SET failed_login_attempts = ? WHERE id = ?",
                        (new_failures, user["id"])
                    )
                    conn.commit()
                    conn.close()
                    attempts_left = MAX_FAILED_ATTEMPTS - new_failures
                    log_security_event(
                        "LOGIN_ATTEMPT", "FAILED",
                        email=email, user_id=user["id"], ip_address=ip_addr,
                        details=f"Incorrect password ({attempts_left} attempts remaining).",
                        db_path=db_path
                    )
                    flash(f"Invalid email or password. ({attempts_left} attempt(s) remaining before temporary lockout)", "danger")
                    return render_template("login.html", email=email), 401

            conn.execute(
                "UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?",
                (user["id"],)
            )
            conn.commit()
            conn.close()

            if user["is_2fa_enabled"] == 1 and user["totp_secret"]:
                session.clear()
                session["pending_2fa_user_id"] = user["id"]
                log_security_event(
                    "PRIMARY_AUTH_PASSED", "PENDING_2FA",
                    email=email, user_id=user["id"], ip_address=ip_addr,
                    details="Password verified; awaiting 6-digit TOTP code.",
                    db_path=db_path
                )
                flash("Password verified. Enter the 6-digit code from your Authenticator app.", "info")
                return redirect(url_for("verify_2fa"))

            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            conn = get_db_connection(db_path)
            conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_iso, user["id"]))
            conn.commit()
            conn.close()

            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["authenticated"] = True
            session["auth_method"] = "Password Only (2FA Disabled)"

            log_security_event(
                "LOGIN_SUCCESS", "SUCCESS",
                email=email, user_id=user["id"], ip_address=ip_addr,
                details="Logged in with password (2FA currently disabled).",
                db_path=db_path
            )
            flash("Welcome back! Consider enabling 2FA below for maximum account protection.", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/verify-2fa", methods=["GET", "POST"])
    @limiter.limit("15 per minute")
    def verify_2fa():
        pending_user_id = session.get("pending_2fa_user_id")
        if not pending_user_id:
            flash("Please log in with your email and password first.", "warning")
            return redirect(url_for("login"))

        db_path = app.config["DATABASE_PATH"]
        conn = get_db_connection(db_path)
        user = conn.execute("SELECT * FROM users WHERE id = ?", (pending_user_id,)).fetchone()
        if not user or user["is_2fa_enabled"] != 1 or not user["totp_secret"]:
            conn.close()
            session.clear()
            flash("Invalid 2FA session. Please log in again.", "danger")
            return redirect(url_for("login"))

        if request.method == "POST":
            otp_code = request.form.get("otp_code", "").strip()
            ip_addr = request.remote_addr or "127.0.0.1"

            is_valid, current_step, reason = verify_totp_with_replay_protection(
                user["totp_secret"],
                otp_code,
                user["last_used_totp_step"]
            )

            if not is_valid:
                conn.close()
                log_security_event(
                    "OTP_VERIFICATION", "FAILED",
                    email=user["email"], user_id=user["id"], ip_address=ip_addr,
                    details=reason,
                    db_path=db_path
                )
                flash(reason, "danger")
                return render_template("verify_2fa.html", email=user["email"]), 401

            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            conn.execute(
                "UPDATE users SET last_used_totp_step = ?, last_login_at = ? WHERE id = ?",
                (current_step, now_iso, user["id"])
            )
            conn.commit()
            conn.close()

            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["authenticated"] = True
            session["auth_method"] = "Password + TOTP 2FA"

            log_security_event(
                "2FA_LOGIN_SUCCESS", "SUCCESS",
                email=user["email"], user_id=user["id"], ip_address=ip_addr,
                details="Two-Factor Authentication verified successfully.",
                db_path=db_path
            )
            flash("Two-Factor Authentication verified! Welcome to your secure dashboard.", "success")
            return redirect(url_for("dashboard"))

        conn.close()
        return render_template("verify_2fa.html", email=user["email"])

    @app.route("/dashboard")
    @login_required
    def dashboard():
        db_path = app.config["DATABASE_PATH"]
        conn = get_db_connection(db_path)
        user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        if not user:
            conn.close()
            session.clear()
            return redirect(url_for("login"))

        logs = conn.execute(
            "SELECT * FROM audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT 10",
            (user["id"],)
        ).fetchall()
        conn.close()

        return render_template(
            "dashboard.html",
            user=user,
            logs=logs,
            auth_method=session.get("auth_method", "Authenticated")
        )

    @app.route("/setup-2fa", methods=["GET", "POST"])
    @login_required
    def setup_2fa():
        db_path = app.config["DATABASE_PATH"]
        conn = get_db_connection(db_path)
        user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        conn.close()

        if user["is_2fa_enabled"] == 1:
            flash("Two-Factor Authentication is already enabled on your account.", "info")
            return redirect(url_for("dashboard"))

        if "setup_totp_secret" not in session:
            session["setup_totp_secret"] = generate_totp_secret()

        secret = session["setup_totp_secret"]
        provisioning_uri = generate_totp_uri(secret, user["email"])
        qr_data_uri = generate_qr_base64(provisioning_uri)

        if request.method == "POST":
            otp_code = request.form.get("otp_code", "").strip()
            ip_addr = request.remote_addr or "127.0.0.1"

            is_valid, current_step, reason = verify_totp_with_replay_protection(
                secret, otp_code, None
            )

            if not is_valid:
                log_security_event(
                    "2FA_SETUP_ATTEMPT", "FAILED",
                    email=user["email"], user_id=user["id"], ip_address=ip_addr,
                    details=f"2FA activation failed: {reason}",
                    db_path=db_path
                )
                flash(f"Verification failed: {reason}", "danger")
                return render_template(
                    "setup_2fa.html",
                    qr_data_uri=qr_data_uri,
                    secret_key=secret,
                    user=user
                ), 400

            conn = get_db_connection(db_path)
            conn.execute(
                "UPDATE users SET totp_secret = ?, is_2fa_enabled = 1, last_used_totp_step = ? WHERE id = ?",
                (secret, current_step, user["id"])
            )
            conn.commit()
            conn.close()

            session.pop("setup_totp_secret", None)
            session["auth_method"] = "Password + TOTP 2FA"

            log_security_event(
                "2FA_ENABLED", "SUCCESS",
                email=user["email"], user_id=user["id"], ip_address=ip_addr,
                details="TOTP Two-Factor Authentication activated for account.",
                db_path=db_path
            )
            flash("Two-Factor Authentication (2FA) has been successfully enabled!", "success")
            return redirect(url_for("dashboard"))

        return render_template(
            "setup_2fa.html",
            qr_data_uri=qr_data_uri,
            secret_key=secret,
            user=user
        )

    @app.route("/disable-2fa", methods=["POST"])
    @login_required
    def disable_2fa():
        confirm_password = request.form.get("confirm_password", "")
        db_path = app.config["DATABASE_PATH"]
        ip_addr = request.remote_addr or "127.0.0.1"

        conn = get_db_connection(db_path)
        user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()

        if not verify_password(confirm_password, user["password_hash"]):
            conn.close()
            log_security_event(
                "2FA_DISABLE_ATTEMPT", "FAILED",
                email=user["email"], user_id=user["id"], ip_address=ip_addr,
                details="Incorrect password provided while attempting to disable 2FA.",
                db_path=db_path
            )
            flash("Incorrect password. 2FA remains enabled for your protection.", "danger")
            return redirect(url_for("dashboard"))

        conn.execute(
            "UPDATE users SET totp_secret = NULL, is_2fa_enabled = 0, last_used_totp_step = NULL WHERE id = ?",
            (user["id"],)
        )
        conn.commit()
        conn.close()

        session["auth_method"] = "Password Only (2FA Disabled)"
        log_security_event(
            "2FA_DISABLED", "WARNING",
            email=user["email"], user_id=user["id"], ip_address=ip_addr,
            details="User disabled Two-Factor Authentication after password confirmation.",
            db_path=db_path
        )
        flash("Two-Factor Authentication has been disabled on your account.", "warning")
        return redirect(url_for("dashboard"))

    @app.route("/logout", methods=["POST"])
    def logout():
        user_id = session.get("user_id")
        db_path = app.config["DATABASE_PATH"]
        if user_id:
            conn = get_db_connection(db_path)
            user = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
            conn.close()
            if user:
                log_security_event(
                    "LOGOUT", "SUCCESS",
                    email=user["email"], user_id=user_id,
                    ip_address=request.remote_addr or "127.0.0.1",
                    details="User logged out and session destroyed.",
                    db_path=db_path
                )
        session.clear()
        flash("You have been securely logged out.", "info")
        return redirect(url_for("login"))

    return app

if __name__ == "__main__":
    application = create_app()
    print("====================================================")
    print("  CyberGuard 2FA Security System Running!")
    print("  Open in browser: http://127.0.0.1:5000")
    print("====================================================")
    application.run(host="127.0.0.1", port=5000, debug=False)
