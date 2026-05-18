from datetime import datetime

from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from app import db
from app.models import Candidate, VoteCommitment, ElectionState, TallyResult, Voter, EligibleStudent, AuditLog
from app.crypto import decrypt_vote, generate_election_keys, protect_private_key, verify_hash_chain, get_chain_head

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


def _require_admin():
    if not current_user.is_authenticated or not current_user.is_admin:
        flash("Admin access required.", "danger")
        return redirect(url_for("vote.index"))
    return None


def _audit(action: str, details: str = "") -> None:
    db.session.add(
        AuditLog(
            actor_id=current_user.id if current_user.is_authenticated else None,
            actor_username=current_user.username if current_user.is_authenticated else None,
            action=action,
            details=details,
        )
    )


def _candidates_locked() -> bool:
    state = ElectionState.get()
    return state.phase != "OPEN" or VoteCommitment.query.count() > 0


@admin_bp.route("/")
@login_required
def dashboard():
    guard = _require_admin()
    if guard:
        return guard

    state = ElectionState.get()
    total_votes = VoteCommitment.query.count()
    total_voters = Voter.query.filter_by(has_voted=True).count()
    total_eligible = EligibleStudent.query.count()
    total_registered = EligibleStudent.query.filter_by(is_registered=True).count()
    candidates = Candidate.query.all()
    results = TallyResult.query.all() if state.phase == "TALLIED" else []
    recent_logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(8).all()

    return render_template(
        "admin/dashboard.html",
        state=state,
        total_votes=total_votes,
        total_voters=total_voters,
        total_eligible=total_eligible,
        total_registered=total_registered,
        candidates=candidates,
        results=results,
        recent_logs=recent_logs,
        current_chain_head=get_chain_head(),
        chain_ok=verify_hash_chain(),
        candidates_locked=_candidates_locked(),
    )


@admin_bp.route("/close", methods=["POST"])
@login_required
def close_election():
    guard = _require_admin()
    if guard:
        return guard

    state = ElectionState.get()
    if state.phase != "OPEN":
        flash("Election is already closed.", "warning")
        return redirect(url_for("admin.dashboard"))

    if not verify_hash_chain():
        flash("Hash-chain verification failed. Election cannot be closed until the issue is investigated.", "danger")
        return redirect(url_for("admin.dashboard"))

    state.phase = "CLOSED"
    state.closed_at = datetime.utcnow()
    state.final_chain_hash = get_chain_head()
    state.total_votes_at_close = VoteCommitment.query.count()
    _audit("CLOSE_ELECTION", f"votes={state.total_votes_at_close}, chain_head={state.final_chain_hash}")
    db.session.commit()
    flash("Election closed. No further votes will be accepted. Final chain head was anchored.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/tally", methods=["POST"])
@login_required
def tally():
    guard = _require_admin()
    if guard:
        return guard

    state = ElectionState.get()
    if state.phase == "OPEN":
        flash("Close the election before tallying.", "warning")
        return redirect(url_for("admin.dashboard"))
    if state.phase == "TALLIED":
        flash("Election has already been tallied.", "info")
        return redirect(url_for("admin.dashboard"))

    if not verify_hash_chain():
        flash("Hash-chain verification failed. Tally stopped to protect election integrity.", "danger")
        return redirect(url_for("admin.dashboard"))

    current_total = VoteCommitment.query.count()
    current_head = get_chain_head()
    if state.total_votes_at_close is not None and current_total != state.total_votes_at_close:
        flash("Vote count changed after election close. Tally stopped.", "danger")
        return redirect(url_for("admin.dashboard"))
    if state.final_chain_hash and current_head != state.final_chain_hash:
        flash("Chain head changed after election close. Tally stopped.", "danger")
        return redirect(url_for("admin.dashboard"))

    TallyResult.query.delete()

    candidates = Candidate.query.all()
    vote_counts = {str(c.id): 0 for c in candidates}
    valid_votes = 0
    invalid_votes = 0

    commitments = VoteCommitment.query.order_by(VoteCommitment.id).all()

    for commitment in commitments:
        try:
            decrypted_candidate_id = decrypt_vote(state.private_key, commitment.encrypted_vote)
            if decrypted_candidate_id in vote_counts:
                vote_counts[decrypted_candidate_id] += 1
                valid_votes += 1
            else:
                invalid_votes += 1
        except Exception:
            invalid_votes += 1

    for candidate in candidates:
        db.session.add(TallyResult(candidate_id=candidate.id, vote_count=vote_counts[str(candidate.id)]))

    state.phase = "TALLIED"
    state.tallied_at = datetime.utcnow()
    _audit("RUN_TALLY", f"valid={valid_votes}, invalid={invalid_votes}, chain_head={current_head}")
    db.session.commit()

    flash(f"Tally complete — {valid_votes} valid votes, {invalid_votes} invalid.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/candidate/add", methods=["POST"])
@login_required
def add_candidate():
    guard = _require_admin()
    if guard:
        return guard

    if _candidates_locked():
        flash("Candidates are frozen after voting starts or after the election closes.", "warning")
        return redirect(url_for("admin.dashboard"))

    name = request.form.get("name", "").strip()
    party = request.form.get("party", "").strip()

    if name and party:
        c = Candidate(name=name, party=party)
        db.session.add(c)
        _audit("ADD_CANDIDATE", f"name={name}, party={party}")
        db.session.commit()
        flash("Candidate added.", "success")
    else:
        flash("Candidate name and party are required.", "danger")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/candidate/delete/<int:candidate_id>", methods=["POST"])
@login_required
def delete_candidate(candidate_id):
    guard = _require_admin()
    if guard:
        return guard

    if _candidates_locked():
        flash("Candidates are frozen after voting starts or after the election closes.", "warning")
        return redirect(url_for("admin.dashboard"))

    c = Candidate.query.get(candidate_id)
    if c:
        _audit("DELETE_CANDIDATE", f"id={c.id}, name={c.name}, party={c.party}")
        db.session.delete(c)
        db.session.commit()
        flash("Candidate deleted.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/election/reset", methods=["POST"])
@login_required
def reset_election():
    guard = _require_admin()
    if guard:
        return guard

    confirm = request.form.get("confirm", "")
    if confirm != "RESET":
        flash("Type RESET to confirm a full election reset.", "danger")
        return redirect(url_for("admin.dashboard"))

    VoteCommitment.query.delete()
    TallyResult.query.delete()
    for v in Voter.query.filter_by(is_admin=False).all():
        v.has_voted = False

    state = ElectionState.get()
    priv, pub = generate_election_keys()
    state.public_key = pub
    state.private_key = protect_private_key(priv)
    state.phase = "OPEN"
    state.closed_at = None
    state.tallied_at = None
    state.final_chain_hash = None
    state.total_votes_at_close = None

    _audit("RESET_ELECTION", "all votes deleted, voter has_voted flags cleared, new keypair generated")
    db.session.commit()

    flash("Election has been reset. A new encrypted keypair was generated.", "success")
    return redirect(url_for("admin.dashboard"))
