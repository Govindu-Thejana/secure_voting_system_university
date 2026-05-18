#!/usr/bin/env python3
"""
seed_admin.py — Creates an admin account for the first run.

Recommended demo usage:
    export SECRET_KEY="change-this-long-random-secret"
    export ELECTION_PRIVATE_KEY_PASSWORD="change-this-election-key-password"
    export SECUREVOTE_ADMIN_PASSWORD="StrongAdminPass123!"
    python seed_admin.py
"""

import os
import secrets

from app import create_app, db, bcrypt
from app.models import Voter, AuditLog

app = create_app()

with app.app_context():
    if Voter.query.filter_by(username="admin").first():
        print("[!] Admin already exists.")
    else:
        admin_password = os.environ.get("SECUREVOTE_ADMIN_PASSWORD")
        generated = False
        if not admin_password:
            admin_password = secrets.token_urlsafe(14)
            generated = True

        admin_email = os.environ.get("SECUREVOTE_ADMIN_EMAIL", "govinduthejana@gmail.com")
        hashed = bcrypt.generate_password_hash(admin_password).decode("utf-8")
        admin = Voter(
            username="admin",
            email=admin_email,
            password=hashed,
            is_admin=True,
        )
        db.session.add(admin)
        db.session.add(AuditLog(actor_username="system", action="SEED_ADMIN", details=f"admin_email={admin_email}"))
        db.session.commit()

        print("[✓] Admin created: username=admin")
        if generated:
            print(f"[!] Generated temporary admin password: {admin_password}")
            print("    Save it now. Set SECUREVOTE_ADMIN_PASSWORD next time for a fixed demo password.")
        else:
            print("[✓] Admin password loaded from SECUREVOTE_ADMIN_PASSWORD.")
