from datetime import datetime

from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from app import db
from app.models import (
    Candidate,
    VoteCommitment,
    ElectionState,
    TallyResult,
    Voter,
    EligibleStudent,
    AuditLog,
)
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


def _selected_election():
    election_id = request.args.get("election_id", type=int)
    if election_id:
        election = ElectionState.query.get(election_id)
        if election:
            return election
    return ElectionState.get()


def _election_from_form():
    election_id = request.form.get("election_id", type=int)
    if not election_id:
        return None
    return ElectionState.query.get(election_id)


def _open_election_exists(exclude_id: int | None = None) -> bool:
    query = ElectionState.query.filter_by(phase="OPEN")
    if exclude_id is not None:
        query = query.filter(ElectionState.id != exclude_id)
    return db.session.query(query.exists()).scalar()


def _candidates_locked(election: ElectionState) -> bool:
    vote_count = VoteCommitment.query.filter_by(election_id=election.id).count()
    return election.phase not in {"DRAFT", "OPEN"} or vote_count > 0


@admin_bp.route("/")
@login_required
def dashboard():
    guard = _require_admin()
    if guard:
        return guard

    state = _selected_election()
    elections = ElectionState.query.order_by(ElectionState.id.desc()).all()
    if not state:
        return render_template("admin/dashboard.html", state=None, elections=elections)

    total_votes = VoteCommitment.query.filter_by(election_id=state.id).count()
    total_voters = sum(1 for status in state.voter_statuses if status.has_voted)
    total_eligible = EligibleStudent.query.count()
    total_registered = EligibleStudent.query.filter_by(is_registered=True).count()
    candidates = Candidate.query.filter_by(election_id=state.id).all()
    results = TallyResult.query.filter_by(election_id=state.id).all() if state.phase == "TALLIED" else []
    recent_logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(8).all()

    return render_template(
        "admin/dashboard.html",
        state=state,
        elections=elections,
        total_votes=total_votes,
        total_voters=total_voters,
        total_eligible=total_eligible,
        total_registered=total_registered,
        candidates=candidates,
        results=results,
        recent_logs=recent_logs,
        current_chain_head=get_chain_head(state.id),
        chain_ok=verify_hash_chain(state.id),
        candidates_locked=_candidates_locked(state),
    )


@admin_bp.route("/election/create", methods=["POST"])
@login_required
def create_election():
    guard = _require_admin()
    if guard:
        return guard

    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    if not title:
        flash("Election title is required.", "danger")
        return redirect(url_for("admin.dashboard"))

    if ElectionState.query.filter_by(election_name=title).first():
        flash("An election with that title already exists.", "danger")
        return redirect(url_for("admin.dashboard"))

    priv, pub = generate_election_keys()
    election = ElectionState(
        election_name=title,
        election_description=description or "New election created from the admin dashboard.",
        phase="DRAFT",
        is_active=False,
        public_key=pub,
        private_key=protect_private_key(priv),
    )
    db.session.add(election)
    db.session.commit()

    _audit("CREATE_ELECTION", f"election_id={election.id}, title={title}, phase=DRAFT")
    db.session.commit()
    flash("New election created in draft mode.", "success")
    return redirect(url_for("admin.dashboard", election_id=election.id))


@admin_bp.route("/election/activate", methods=["POST"])
@login_required
def activate_election():
    guard = _require_admin()
    if guard:
        return guard

    election = _election_from_form()
    if not election:
        flash("Election not found.", "danger")
        return redirect(url_for("admin.dashboard"))

    if election.phase == "TALLIED":
        flash("Tallied elections are archival and cannot be reopened.", "warning")
        return redirect(url_for("admin.dashboard", election_id=election.id))

    if _open_election_exists(exclude_id=election.id):
        flash("Close the currently open election before opening another one.", "danger")
        return redirect(url_for("admin.dashboard", election_id=election.id))

    ElectionState.query.update({"is_active": False})
    election.is_active = True
    if election.phase == "DRAFT":
        election.phase = "OPEN"
    db.session.commit()

    _audit("ACTIVATE_ELECTION", f"election_id={election.id}, title={election.election_name}, phase={election.phase}")
    db.session.commit()
    flash(f"{election.election_name} is now the active election.", "success")
    return redirect(url_for("admin.dashboard", election_id=election.id))


@admin_bp.route("/close", methods=["POST"])
@login_required
def close_election():
    guard = _require_admin()
    if guard:
        return guard

    state = _election_from_form()
    if not state:
        flash("Election not found.", "danger")
        return redirect(url_for("admin.dashboard"))

    if state.phase != "OPEN":
        flash("Only open elections can be closed.", "warning")
        return redirect(url_for("admin.dashboard", election_id=state.id))

    if not verify_hash_chain(state.id):
        flash("Hash-chain verification failed. Election cannot be closed until the issue is investigated.", "danger")
        return redirect(url_for("admin.dashboard", election_id=state.id))

    state.phase = "CLOSED"
    state.is_active = False
    state.closed_at = datetime.utcnow()
    state.final_chain_hash = get_chain_head(state.id)
    state.total_votes_at_close = VoteCommitment.query.filter_by(election_id=state.id).count()
    _audit("CLOSE_ELECTION", f"election_id={state.id}, votes={state.total_votes_at_close}, chain_head={state.final_chain_hash}")
    db.session.commit()
    flash("Election closed. No further votes will be accepted. Final chain head was anchored.", "success")
    return redirect(url_for("admin.dashboard", election_id=state.id))


@admin_bp.route("/tally", methods=["POST"])
@login_required
def tally():
    guard = _require_admin()
    if guard:
        return guard

    state = _election_from_form()
    if not state:
        flash("Election not found.", "danger")
        return redirect(url_for("admin.dashboard"))

    if state.phase == "OPEN":
        flash("Close the election before tallying.", "warning")
        return redirect(url_for("admin.dashboard", election_id=state.id))
    if state.phase == "TALLIED":
        flash("Election has already been tallied.", "info")
        return redirect(url_for("admin.dashboard", election_id=state.id))
    if state.phase == "DRAFT":
        flash("Draft elections cannot be tallied.", "warning")
        return redirect(url_for("admin.dashboard", election_id=state.id))

    if not verify_hash_chain(state.id):
        flash("Hash-chain verification failed. Tally stopped to protect election integrity.", "danger")
        return redirect(url_for("admin.dashboard", election_id=state.id))

    current_total = VoteCommitment.query.filter_by(election_id=state.id).count()
    current_head = get_chain_head(state.id)
    if state.total_votes_at_close is not None and current_total != state.total_votes_at_close:
        flash("Vote count changed after election close. Tally stopped.", "danger")
        return redirect(url_for("admin.dashboard", election_id=state.id))
    if state.final_chain_hash and current_head != state.final_chain_hash:
        flash("Chain head changed after election close. Tally stopped.", "danger")
        return redirect(url_for("admin.dashboard", election_id=state.id))

    TallyResult.query.filter_by(election_id=state.id).delete()

    candidates = Candidate.query.filter_by(election_id=state.id).all()
    vote_counts = {str(c.id): 0 for c in candidates}
    valid_votes = 0
    invalid_votes = 0

    commitments = VoteCommitment.query.filter_by(election_id=state.id).order_by(VoteCommitment.id).all()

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
        db.session.add(TallyResult(election_id=state.id, candidate_id=candidate.id, vote_count=vote_counts[str(candidate.id)]))

    state.phase = "TALLIED"
    state.tallied_at = datetime.utcnow()
    _audit("RUN_TALLY", f"election_id={state.id}, valid={valid_votes}, invalid={invalid_votes}, chain_head={current_head}")
    db.session.commit()

    flash(f"Tally complete — {valid_votes} valid votes, {invalid_votes} invalid.", "success")
    return redirect(url_for("admin.dashboard", election_id=state.id))


@admin_bp.route("/candidate/add", methods=["POST"])
@login_required
def add_candidate():
    guard = _require_admin()
    if guard:
        return guard

    election = _election_from_form()
    if not election:
        flash("Election not found.", "danger")
        return redirect(url_for("admin.dashboard"))

    if _candidates_locked(election):
        flash("Candidates are frozen after voting starts or once the election is closed.", "warning")
        return redirect(url_for("admin.dashboard", election_id=election.id))

    name = request.form.get("name", "").strip()
    party = request.form.get("party", "").strip()

    if name and party:
        c = Candidate(election_id=election.id, name=name, party=party)
        db.session.add(c)
        _audit("ADD_CANDIDATE", f"election_id={election.id}, name={name}, party={party}")
        db.session.commit()
        flash("Candidate added.", "success")
    else:
        flash("Candidate name and party are required.", "danger")
    return redirect(url_for("admin.dashboard", election_id=election.id))


@admin_bp.route("/candidate/delete/<int:candidate_id>", methods=["POST"])
@login_required
def delete_candidate(candidate_id):
    guard = _require_admin()
    if guard:
        return guard

    election = _election_from_form()
    if not election:
        flash("Election not found.", "danger")
        return redirect(url_for("admin.dashboard"))

    if _candidates_locked(election):
        flash("Candidates are frozen after voting starts or once the election is closed.", "warning")
        return redirect(url_for("admin.dashboard", election_id=election.id))

    c = Candidate.query.filter_by(id=candidate_id, election_id=election.id).first()
    if c:
        _audit("DELETE_CANDIDATE", f"election_id={election.id}, id={c.id}, name={c.name}, party={c.party}")
        db.session.delete(c)
        db.session.commit()
        flash("Candidate deleted.", "success")
    return redirect(url_for("admin.dashboard", election_id=election.id))
