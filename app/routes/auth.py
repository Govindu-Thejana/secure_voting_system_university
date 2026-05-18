from datetime import datetime, timedelta
from email.message import EmailMessage
import logging
import smtplib
import ssl
from urllib.parse import urlparse
import re
import secrets

from flask import Blueprint, current_app, render_template, redirect, url_for, flash, request, session
from flask_login import login_user, logout_user, login_required, current_user
from app import db, bcrypt, limiter
from app.models import Voter, EligibleStudent, PendingRegistration


auth_bp = Blueprint("auth", __name__, url_prefix="/auth")

STUDENT_INDEX_RE = re.compile(r"^EG/20\d{2}/\d{4}$")
UNIVERSITY_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@engug\.ruh\.ac\.lk$")
GMAIL_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@gmail\.com$")
OTP_EXPIRY_MINUTES = 5
MAX_OTP_ATTEMPTS = 5


def _safe_next_url(next_url: str | None) -> str | None:
    if not next_url:
        return None
    parsed = urlparse(next_url)
    if parsed.scheme or parsed.netloc:
        return None
    if not next_url.startswith("/") or next_url.startswith("//"):
        return None
    return next_url


def _normalize_student_index(value: str) -> str:
    return value.strip().upper()


def _generate_otp() -> str:
    return f"{secrets.randbelow(900000) + 100000}"


def _send_demo_otp(email: str, otp_code: str, purpose: str) -> None:
    print("\n" + "=" * 60)
    print(f"📧 DEMO OTP EMAIL TO: {email}")
    print(f"🔒 Purpose: {purpose}")
    print(f"🔢 OTP: {otp_code}")
    print("=" * 60 + "\n")


def _send_otp_email(email: str, otp_code: str, purpose: str) -> bool:
    mail_username = current_app.config.get("MAIL_USERNAME", "").strip()
    mail_password = current_app.config.get("MAIL_PASSWORD", "").strip()

    if not mail_username or not mail_password:
        logging.warning("MAIL_USERNAME or MAIL_PASSWORD is not configured. OTP email will use terminal fallback.")
        _send_demo_otp(email, otp_code, purpose)
        return False

    message = EmailMessage()
    message["Subject"] = f"SecureVote OTP - {purpose}"
    message["From"] = current_app.config.get("MAIL_DEFAULT_SENDER", mail_username)
    message["To"] = email
    message.set_content(
        f"{purpose}\n\n"
        f"Your SecureVote verification code is: {otp_code}\n\n"
        f"This code expires in {OTP_EXPIRY_MINUTES} minutes.\n"
        f"If you did not request this code, you can ignore this email."
    )

    try:
        smtp_server = current_app.config.get("MAIL_SERVER", "smtp.gmail.com")
        smtp_port = int(current_app.config.get("MAIL_PORT", 587))
        use_tls = bool(current_app.config.get("MAIL_USE_TLS", True))

        if use_tls:
            with smtplib.SMTP(smtp_server, smtp_port, timeout=15) as server:
                server.starttls(context=ssl.create_default_context())
                server.login(mail_username, mail_password)
                server.send_message(message)
        else:
            with smtplib.SMTP_SSL(smtp_server, smtp_port, timeout=15, context=ssl.create_default_context()) as server:
                server.login(mail_username, mail_password)
                server.send_message(message)
        return True
    except Exception:
        logging.exception("Failed to send OTP email to %s. Falling back to terminal output.", email)
        _send_demo_otp(email, otp_code, purpose)
        return False


def _cleanup_expired_pending_registrations() -> None:
    PendingRegistration.query.filter(PendingRegistration.expires_at < datetime.utcnow()).delete()
    db.session.commit()


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def register():
    if current_user.is_authenticated:
        return redirect(url_for("vote.index"))

    if request.method == "POST":
        _cleanup_expired_pending_registrations()

        student_index = _normalize_student_index(request.form.get("student_index", ""))
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        otp_email = request.form.get("otp_email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        delivery_email = otp_email or email

        error = None
        eligible_student = None

        if not student_index or not username or not email or not password:
            error = "All fields are required."
        elif not STUDENT_INDEX_RE.fullmatch(student_index):
            error = "Student index must use the format EG/2021/1234."
        elif not UNIVERSITY_EMAIL_RE.fullmatch(email):
            error = "Use your official Engineering university email, for example abcde23@engug.ruh.ac.lk."
        elif otp_email and not (
            GMAIL_EMAIL_RE.fullmatch(otp_email) or UNIVERSITY_EMAIL_RE.fullmatch(otp_email)
        ):
            error = "OTP delivery email must be either a valid Gmail address or your university email."
        elif password != confirm:
            error = "Passwords do not match."
        elif len(password) < 8:
            error = "Password must be at least 8 characters."
        elif Voter.query.filter_by(username=username).first():
            error = "Username already taken."
        elif Voter.query.filter_by(email=email).first():
            error = "Email already registered."
        elif Voter.query.filter_by(student_index=student_index).first():
            error = "This student index is already registered."
        else:
            eligible_student = EligibleStudent.query.filter_by(
                student_index=student_index,
                university_email=email,
            ).first()
            if not eligible_student:
                error = "This student index and university email pair is not in the eligible student list."
            elif eligible_student.is_registered:
                error = "This eligible student has already registered."

        if error:
            flash(error, "danger")
        else:
            PendingRegistration.query.filter(
                (PendingRegistration.student_index == student_index)
                | (PendingRegistration.university_email == email)
                | (PendingRegistration.username == username)
            ).delete()

            otp_code = _generate_otp()
            pending = PendingRegistration(
                student_index=student_index,
                university_email=email,
                username=username,
                password_hash=bcrypt.generate_password_hash(password).decode("utf-8"),
                otp_hash=bcrypt.generate_password_hash(otp_code).decode("utf-8"),
                expires_at=datetime.utcnow() + timedelta(minutes=OTP_EXPIRY_MINUTES),
            )
            db.session.add(pending)
            db.session.commit()

            session["pending_registration_id"] = pending.id
            session["pending_registration_delivery_email"] = delivery_email
            otp_sent = _send_otp_email(delivery_email, otp_code, "Student registration verification")
            if otp_sent:
                flash(f"A 6-digit verification code was sent to {delivery_email}.", "info")
            else:
                flash("OTP email delivery is using the demo fallback right now. Check the Flask terminal for the 6-digit code.", "warning")
            return redirect(url_for("auth.verify_registration"))

    return render_template("auth/register.html")


@auth_bp.route("/verify_registration", methods=["GET", "POST"])
@limiter.limit("8 per minute")
def verify_registration():
    pending_id = session.get("pending_registration_id")
    if not pending_id:
        flash("Start registration first.", "warning")
        return redirect(url_for("auth.register"))

    pending = PendingRegistration.query.get(pending_id)
    if not pending:
        session.pop("pending_registration_id", None)
        session.pop("pending_registration_delivery_email", None)
        flash("Registration session expired. Please register again.", "warning")
        return redirect(url_for("auth.register"))

    if pending.expires_at < datetime.utcnow():
        db.session.delete(pending)
        db.session.commit()
        session.pop("pending_registration_id", None)
        session.pop("pending_registration_delivery_email", None)
        flash("Verification code expired. Please register again.", "warning")
        return redirect(url_for("auth.register"))

    if request.method == "POST":
        token = request.form.get("token", "").strip()
        if pending.attempts >= MAX_OTP_ATTEMPTS:
            db.session.delete(pending)
            db.session.commit()
            session.pop("pending_registration_id", None)
            session.pop("pending_registration_delivery_email", None)
            flash("Too many invalid attempts. Please register again.", "danger")
            return redirect(url_for("auth.register"))

        if bcrypt.check_password_hash(pending.otp_hash, token):
            eligible_student = EligibleStudent.query.filter_by(
                student_index=pending.student_index,
                university_email=pending.university_email,
            ).first()
            if not eligible_student or eligible_student.is_registered:
                flash("Student eligibility check failed.", "danger")
                return redirect(url_for("auth.register"))

            voter = Voter(
                student_index=pending.student_index,
                full_name=eligible_student.full_name,
                username=pending.username,
                email=pending.university_email,
                password=pending.password_hash,
                is_admin=False,
            )
            eligible_student.is_registered = True
            db.session.add(voter)
            db.session.delete(pending)
            db.session.commit()
            session.pop("pending_registration_id", None)
            session.pop("pending_registration_delivery_email", None)

            flash("Registration verified successfully. Please log in.", "success")
            return redirect(url_for("auth.login"))

        pending.attempts += 1
        db.session.commit()
        flash("Invalid verification code.", "danger")

    delivery_email = session.get("pending_registration_delivery_email") or pending.university_email
    return render_template("auth/verify_registration.html", email=delivery_email, student_index=pending.student_index)


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("vote.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        voter = Voter.query.filter_by(username=username).first()

        if voter and bcrypt.check_password_hash(voter.password, password):
            if voter.is_admin:
                flash("Admin accounts must use the Admin Portal.", "warning")
                return redirect(url_for("auth.admin_login"))
            login_user(voter)
            return redirect(_safe_next_url(request.args.get("next")) or url_for("vote.index"))

        flash("Invalid username or password.", "danger")

    return render_template("auth/login.html")


@auth_bp.route("/admin_login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def admin_login():
    if current_user.is_authenticated:
        if current_user.is_admin:
            return redirect(url_for("admin.dashboard"))
        return redirect(url_for("vote.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        voter = Voter.query.filter_by(username=username).first()

        if voter and bcrypt.check_password_hash(voter.password, password):
            if not voter.is_admin:
                flash("Voter accounts cannot access the Admin Portal.", "danger")
                return redirect(url_for("auth.login"))

            session["pending_2fa_user_id"] = voter.id
            session.pop("admin_otp_hash", None)
            session.pop("admin_otp_expires_at", None)
            session.pop("admin_otp_attempts", None)
            return redirect(url_for("auth.two_factor"))

        flash("Invalid admin credentials.", "danger")

    return render_template("auth/admin_login.html")


@auth_bp.route("/two_factor", methods=["GET", "POST"])
@limiter.limit("6 per minute")
def two_factor():
    user_id = session.get("pending_2fa_user_id")
    if not user_id:
        return redirect(url_for("auth.admin_login"))

    voter = Voter.query.get(user_id)
    if not voter or not voter.is_admin:
        session.clear()
        return redirect(url_for("auth.admin_login"))

    now = datetime.utcnow()
    expires_at_raw = session.get("admin_otp_expires_at")
    otp_expired = True
    if expires_at_raw:
        try:
            otp_expired = datetime.fromisoformat(expires_at_raw) < now
        except ValueError:
            otp_expired = True

    if request.method == "GET" and (not session.get("admin_otp_hash") or otp_expired):
        otp_code = _generate_otp()
        session["admin_otp_hash"] = bcrypt.generate_password_hash(otp_code).decode("utf-8")
        session["admin_otp_expires_at"] = (now + timedelta(minutes=OTP_EXPIRY_MINUTES)).isoformat()
        session["admin_otp_attempts"] = 0
        otp_sent = _send_otp_email(voter.email, otp_code, "Admin login verification")
        if otp_sent:
            flash(f"A 6-digit PIN has been sent to {voter.email}.", "info")
        else:
            flash("OTP email delivery is using the demo fallback right now. Check the Flask terminal for the 6-digit PIN.", "warning")

    if request.method == "POST":
        token = request.form.get("token", "").strip()
        expected_hash = session.get("admin_otp_hash")
        attempts = int(session.get("admin_otp_attempts", 0))

        if otp_expired or not expected_hash:
            session.pop("admin_otp_hash", None)
            flash("PIN expired. Refresh the page to generate a new PIN.", "warning")
        elif attempts >= MAX_OTP_ATTEMPTS:
            session.clear()
            flash("Too many invalid PIN attempts. Please log in again.", "danger")
            return redirect(url_for("auth.admin_login"))
        elif bcrypt.check_password_hash(expected_hash, token):
            login_user(voter)
            session.pop("pending_2fa_user_id", None)
            session.pop("admin_otp_hash", None)
            session.pop("admin_otp_expires_at", None)
            session.pop("admin_otp_attempts", None)
            return redirect(url_for("admin.dashboard"))
        else:
            session["admin_otp_attempts"] = attempts + 1
            flash("Invalid PIN code.", "danger")

    return render_template("auth/two_factor.html", email=voter.email)


@auth_bp.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))
