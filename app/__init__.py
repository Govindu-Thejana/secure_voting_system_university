import logging
import os
import secrets
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_bcrypt import Bcrypt
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address


db = SQLAlchemy()
login_manager = LoginManager()
bcrypt = Bcrypt()
csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address)


def create_app():
    app = Flask(__name__)

    secret_key = os.environ.get("SECRET_KEY")
    if not secret_key:
        secret_key = secrets.token_hex(32)
        logging.warning("SECRET_KEY was not set. A temporary development key was generated.")

    app.config["SECRET_KEY"] = secret_key
    app.config["ELECTION_PRIVATE_KEY_PASSWORD"] = os.environ.get(
        "ELECTION_PRIVATE_KEY_PASSWORD", "securevote-demo-election-key-change-me"
    )
    app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///votes.db")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["WTF_CSRF_ENABLED"] = True
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = os.environ.get("FLASK_ENV") == "production"
    app.config["MAIL_SERVER"] = os.environ.get("MAIL_SERVER", "smtp.gmail.com")
    app.config["MAIL_PORT"] = int(os.environ.get("MAIL_PORT", "587"))
    app.config["MAIL_USE_TLS"] = os.environ.get("MAIL_USE_TLS", "true").lower() == "true"
    app.config["MAIL_USERNAME"] = os.environ.get("MAIL_USERNAME", "")
    app.config["MAIL_PASSWORD"] = os.environ.get("MAIL_PASSWORD", "")
    app.config["MAIL_DEFAULT_SENDER"] = os.environ.get(
        "MAIL_DEFAULT_SENDER",
        app.config["MAIL_USERNAME"] or "no-reply-securevote@gmail.com",
    )

    db.init_app(app)
    bcrypt.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "info"

    from app.routes.auth import auth_bp
    from app.routes.vote import vote_bp
    from app.routes.admin import admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(vote_bp)
    app.register_blueprint(admin_bp)

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' https://cdnjs.cloudflare.com 'unsafe-inline'; "
            "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
            "font-src https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
        )
        return response

    with app.app_context():
        db.create_all()
        _seed_candidates()
        _seed_eligible_students()
        _ensure_election_keys()

    # Periodic background job for checking hash chain.
    from apscheduler.schedulers.background import BackgroundScheduler
    from app.crypto import verify_hash_chain

    scheduler = BackgroundScheduler(daemon=True)

    def check_chain():
        with app.app_context():
            if not verify_hash_chain():
                logging.error("CRITICAL ALARM: Hash chain verification failed. Tampering detected.")

    scheduler.add_job(func=check_chain, trigger="interval", seconds=60, id="hash_chain_audit", replace_existing=True)
    scheduler.start()

    return app


def _seed_candidates():
    from app.models import Candidate

    if Candidate.query.count() == 0:
        candidates = [
            Candidate(name="Alice Mercer", party="Progressive Alliance"),
            Candidate(name="Brian Holloway", party="Liberty First"),
            Candidate(name="Clara Voss", party="Green Horizon"),
        ]
        db.session.bulk_save_objects(candidates)
        db.session.commit()


def _seed_eligible_students():
    from app.models import EligibleStudent

    sample_students = [
        ("EG/2021/1234", "abcde23@engug.ruh.ac.lk", "Demo Engineering Student"),
        ("EG/2021/1001", "kasun21@engug.ruh.ac.lk", "Kasun Perera"),
        ("EG/2021/1002", "nimesha21@engug.ruh.ac.lk", "Nimesha Silva"),
        ("EG/2021/1003", "thejan21@engug.ruh.ac.lk", "Thejan Lakmal"),
        ("EG/2021/1004", "dilini21@engug.ruh.ac.lk", "Dilini Fernando"),
        ("EG/2021/1005", "sajith21@engug.ruh.ac.lk", "Sajith Madushan"),
        ("EG/2021/1006", "pavithra21@engug.ruh.ac.lk", "Pavithra Jayasinghe"),
        ("EG/2021/1007", "ramesh21@engug.ruh.ac.lk", "Ramesh Kularatne"),
        ("EG/2021/1008", "ishara21@engug.ruh.ac.lk", "Ishara Wickramasinghe"),
        ("EG/2021/1009", "tharushi21@engug.ruh.ac.lk", "Tharushi Hettiarachchi"),
        ("EG/2021/1010", "minura21@engug.ruh.ac.lk", "Minura Ekanayake"),
        ("EG/2021/1011", "senuja21@engug.ruh.ac.lk", "Senuja Amarasinghe"),
        ("EG/2021/1012", "nadeesha21@engug.ruh.ac.lk", "Nadeesha Gamage"),
        ("EG/2021/1013", "oshan21@engug.ruh.ac.lk", "Oshan Wijeratne"),
        ("EG/2021/1014", "hashini21@engug.ruh.ac.lk", "Hashini Rajapaksha"),
        ("EG/2021/1015", "janith21@engug.ruh.ac.lk", "Janith De Silva"),
        ("EG/2021/1016", "amalka21@engug.ruh.ac.lk", "Amalka Ranasinghe"),
        ("EG/2021/1017", "shavindi21@engug.ruh.ac.lk", "Shavindi Liyanage"),
        ("EG/2021/1018", "kavishka21@engug.ruh.ac.lk", "Kavishka Senanayake"),
        ("EG/2021/1019", "supuni21@engug.ruh.ac.lk", "Supuni Karunaratne"),
        ("EG/2021/1020", "vidura21@engug.ruh.ac.lk", "Vidura Dissanayake"),
    ]

    for index_no, email, full_name in sample_students:
        exists = EligibleStudent.query.filter_by(student_index=index_no).first()
        if not exists:
            db.session.add(
                EligibleStudent(
                    student_index=index_no,
                    university_email=email,
                    full_name=full_name,
                    faculty="Engineering",
                )
            )
    db.session.commit()


def _ensure_election_keys():
    from app.models import ElectionState
    from app.crypto import generate_election_keys, protect_private_key

    state = ElectionState.get()
    if not state.public_key or not state.private_key:
        priv, pub = generate_election_keys()
        state.public_key = pub
        state.private_key = protect_private_key(priv)
        db.session.commit()
