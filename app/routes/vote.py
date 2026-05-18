import base64

from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from app import db
from app.models import Candidate, VoteCommitment, ElectionState
from app.crypto import extend_chain, get_last_chain_hash, sha256, verify_hash_chain

vote_bp = Blueprint("vote", __name__)


@vote_bp.route("/")
@login_required
def index():
    state = ElectionState.get()
    candidates = Candidate.query.all()
    return render_template("vote/index.html", candidates=candidates, state=state)


@vote_bp.route("/cast", methods=["POST"])
@login_required
def cast():
    if current_user.is_admin:
        flash("Admin accounts cannot cast votes.", "danger")
        return redirect(url_for("admin.dashboard"))

    state = ElectionState.get()

    if state.phase != "OPEN":
        flash("The election is no longer accepting votes.", "warning")
        return redirect(url_for("vote.index"))

    if current_user.has_voted:
        flash("You have already cast your vote.", "warning")
        return redirect(url_for("vote.index"))

    encrypted_vote = request.form.get("encrypted_vote", "").strip()
    if not encrypted_vote:
        flash("Invalid vote payload.", "danger")
        return redirect(url_for("vote.index"))

    try:
        decoded = base64.b64decode(encrypted_vote, validate=True)
        if len(decoded) != 256:  # RSA-2048 ciphertext size
            raise ValueError("unexpected ciphertext length")
    except Exception:
        flash("Invalid encrypted vote format.", "danger")
        return redirect(url_for("vote.index"))

    if not verify_hash_chain():
        flash("Election integrity check failed. Voting is temporarily blocked.", "danger")
        return redirect(url_for("vote.index"))

    vote_hash = sha256(encrypted_vote)
    prev_chain = get_last_chain_hash()
    chain_hash = extend_chain(vote_hash, prev_chain)

    commitment = VoteCommitment(vote_hash=vote_hash, encrypted_vote=encrypted_vote, chain_hash=chain_hash)
    db.session.add(commitment)
    current_user.has_voted = True
    db.session.commit()

    flash("Your encrypted vote has been recorded securely.", "success")
    return redirect(url_for("vote.index"))
