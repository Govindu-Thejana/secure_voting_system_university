import base64

from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from app import db
from app.models import Candidate, VoteCommitment, ElectionState, VoterElection
from app.crypto import extend_chain, get_last_chain_hash, get_chain_head, sha256, verify_hash_chain

vote_bp = Blueprint("vote", __name__)


def _get_or_create_voter_status(voter_id: int, election_id: int) -> VoterElection:
    status = VoterElection.query.filter_by(voter_id=voter_id, election_id=election_id).first()
    if not status:
        status = VoterElection(voter_id=voter_id, election_id=election_id, has_voted=False)
        db.session.add(status)
        db.session.flush()
    return status


def _selected_public_election():
    election_id = request.args.get("election_id", type=int)
    if election_id:
        election = ElectionState.query.get(election_id)
        if election:
            return election
    election = ElectionState.get_active()
    if election:
        return election
    return ElectionState.query.order_by(ElectionState.id.desc()).first()


@vote_bp.route("/bulletin")
def bulletin_board():
    state = _selected_public_election()
    elections = ElectionState.query.order_by(ElectionState.id.desc()).all()
    if not state:
        return render_template("vote/bulletin.html", state=None, elections=elections, commitments=[])

    commitments = VoteCommitment.query.filter_by(election_id=state.id).order_by(VoteCommitment.id).all()
    return render_template(
        "vote/bulletin.html",
        state=state,
        elections=elections,
        commitments=commitments,
        current_chain_head=get_chain_head(state.id),
        chain_ok=verify_hash_chain(state.id),
    )


@vote_bp.route("/")
@login_required
def index():
    state = ElectionState.get_active()
    if not state:
        flash("There is no active election right now.", "warning")
        return render_template("vote/index.html", candidates=[], state=None, voter_status=None)

    candidates = Candidate.query.filter_by(election_id=state.id).all()
    voter_status = _get_or_create_voter_status(current_user.id, state.id) if not current_user.is_admin else None
    db.session.commit()
    return render_template("vote/index.html", candidates=candidates, state=state, voter_status=voter_status)


@vote_bp.route("/cast", methods=["POST"])
@login_required
def cast():
    if current_user.is_admin:
        flash("Admin accounts cannot cast votes.", "danger")
        return redirect(url_for("admin.dashboard"))

    state = ElectionState.get_active()
    if not state:
        flash("There is no open election available for voting.", "warning")
        return redirect(url_for("vote.index"))

    if state.phase != "OPEN":
        flash("The election is no longer accepting votes.", "warning")
        return redirect(url_for("vote.index"))

    voter_status = _get_or_create_voter_status(current_user.id, state.id)
    if voter_status.has_voted:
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

    if not verify_hash_chain(state.id):
        flash("Election integrity check failed. Voting is temporarily blocked.", "danger")
        return redirect(url_for("vote.index"))

    vote_hash = sha256(encrypted_vote)
    prev_chain = get_last_chain_hash(state.id)
    chain_hash = extend_chain(vote_hash, prev_chain)

    commitment = VoteCommitment(
        election_id=state.id,
        vote_hash=vote_hash,
        encrypted_vote=encrypted_vote,
        chain_hash=chain_hash,
    )
    db.session.add(commitment)
    voter_status.has_voted = True
    current_user.has_voted = True
    db.session.commit()

    flash(f"Your encrypted vote has been recorded securely. Bulletin board hash: {vote_hash}", "success")
    return redirect(url_for("vote.index"))
