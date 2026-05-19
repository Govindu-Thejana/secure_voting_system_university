from flask_login import UserMixin
from app import db, login_manager


@login_manager.user_loader
def load_user(user_id):
    return Voter.query.get(int(user_id))


class Voter(db.Model, UserMixin):
    __tablename__ = "voters"

    id            = db.Column(db.Integer, primary_key=True)
    student_index = db.Column(db.String(20), unique=True, nullable=True)
    full_name     = db.Column(db.String(120), nullable=True)
    username      = db.Column(db.String(80), unique=True, nullable=False)
    email         = db.Column(db.String(120), unique=True, nullable=False)
    password      = db.Column(db.String(200), nullable=False)
    has_voted     = db.Column(db.Boolean, default=False, nullable=False)
    is_admin      = db.Column(db.Boolean, default=False, nullable=False)
    created_at    = db.Column(db.DateTime, server_default=db.func.now())

    def __repr__(self):
        return f"<Voter {self.username}>"


class VoterElection(db.Model):
    __tablename__ = "voter_elections"

    id          = db.Column(db.Integer, primary_key=True)
    voter_id    = db.Column(db.Integer, db.ForeignKey("voters.id"), nullable=False, index=True)
    election_id = db.Column(db.Integer, db.ForeignKey("election_state.id"), nullable=False, index=True)
    has_voted   = db.Column(db.Boolean, default=False, nullable=False)
    created_at  = db.Column(db.DateTime, server_default=db.func.now())

    voter       = db.relationship("Voter", backref=db.backref("election_statuses", lazy=True, cascade="all, delete-orphan"))
    election    = db.relationship("ElectionState", backref=db.backref("voter_statuses", lazy=True, cascade="all, delete-orphan"))

    __table_args__ = (
        db.UniqueConstraint("voter_id", "election_id", name="uq_voter_election"),
    )


class EligibleStudent(db.Model):
    """Whitelist of university students allowed to register.

    A student can create exactly one voter account only if both the student
    index and the university email match this table.
    """
    __bind_key__ = "eligible"
    __tablename__ = "eligible_students"

    id                = db.Column(db.Integer, primary_key=True)
    student_index     = db.Column(db.String(20), unique=True, nullable=False)
    university_email  = db.Column(db.String(120), unique=True, nullable=False)
    full_name         = db.Column(db.String(120), nullable=False)
    faculty           = db.Column(db.String(80), default="Engineering", nullable=False)
    is_registered     = db.Column(db.Boolean, default=False, nullable=False)
    created_at        = db.Column(db.DateTime, server_default=db.func.now())

    def __repr__(self):
        return f"<EligibleStudent {self.student_index}>"


class PendingRegistration(db.Model):
    """Temporary server-side storage for email OTP verification."""
    __tablename__ = "pending_registrations"

    id               = db.Column(db.Integer, primary_key=True)
    student_index    = db.Column(db.String(20), nullable=False)
    university_email = db.Column(db.String(120), nullable=False)
    username         = db.Column(db.String(80), nullable=False)
    password_hash    = db.Column(db.String(200), nullable=False)
    otp_hash         = db.Column(db.String(200), nullable=False)
    attempts         = db.Column(db.Integer, default=0, nullable=False)
    expires_at       = db.Column(db.DateTime, nullable=False)
    created_at       = db.Column(db.DateTime, server_default=db.func.now())


class Candidate(db.Model):
    __tablename__ = "candidates"

    id          = db.Column(db.Integer, primary_key=True)
    election_id = db.Column(db.Integer, db.ForeignKey("election_state.id"), nullable=False, index=True)
    name        = db.Column(db.String(100), nullable=False)
    party       = db.Column(db.String(100), nullable=False)

    election    = db.relationship("ElectionState", backref=db.backref("candidates", lazy=True, cascade="all, delete-orphan"))

    def __repr__(self):
        return f"<Candidate {self.name}>"


class VoteCommitment(db.Model):
    __tablename__ = "vote_commitments"

    id             = db.Column(db.Integer, primary_key=True)
    election_id    = db.Column(db.Integer, db.ForeignKey("election_state.id"), nullable=False, index=True)
    vote_hash      = db.Column(db.String(64), unique=True, nullable=False)
    encrypted_vote = db.Column(db.Text, nullable=False)  # RSA encrypted candidate ID
    chain_hash     = db.Column(db.String(64), nullable=False)
    committed_at   = db.Column(db.DateTime, server_default=db.func.now())

    election       = db.relationship("ElectionState", backref=db.backref("vote_commitments", lazy=True, cascade="all, delete-orphan"))

    def __repr__(self):
        return f"<VoteCommitment {self.vote_hash[:12]}...>"


class ElectionState(db.Model):
    __tablename__ = "election_state"

    id                   = db.Column(db.Integer, primary_key=True)
    election_name        = db.Column(db.String(160), nullable=True)
    election_description = db.Column(db.Text, nullable=True)
    phase                = db.Column(db.String(20), default="OPEN", nullable=False)
    is_active            = db.Column(db.Boolean, default=False, nullable=False)
    closed_at            = db.Column(db.DateTime, nullable=True)
    tallied_at           = db.Column(db.DateTime, nullable=True)
    public_key           = db.Column(db.Text, nullable=True)
    private_key          = db.Column(db.Text, nullable=True)  # Encrypted at rest when configured
    final_chain_hash     = db.Column(db.String(64), nullable=True)
    total_votes_at_close = db.Column(db.Integer, nullable=True)
    created_at           = db.Column(db.DateTime, server_default=db.func.now())

    @classmethod
    def get(cls):
        state = cls.query.filter_by(is_active=True).order_by(cls.id.desc()).first()
        if not state:
            state = cls.query.order_by(cls.id.asc()).first()
        if not state:
            state = cls(
                election_name="University Student Council Election",
                election_description="Default demo election for SecureVote.",
                phase="OPEN",
                is_active=True,
            )
            db.session.add(state)
            db.session.commit()
        elif not state.election_name:
            state.election_name = "University Student Council Election"
            if not state.election_description:
                state.election_description = "Default demo election for SecureVote."
            db.session.commit()
        return state

    @classmethod
    def get_active(cls):
        return cls.query.filter_by(is_active=True).order_by(cls.id.desc()).first()


class TallyResult(db.Model):
    __tablename__ = "tally_results"

    id           = db.Column(db.Integer, primary_key=True)
    election_id  = db.Column(db.Integer, db.ForeignKey("election_state.id"), nullable=False, index=True)
    candidate_id = db.Column(db.Integer, db.ForeignKey("candidates.id"), nullable=False)
    vote_count   = db.Column(db.Integer, default=0, nullable=False)
    candidate    = db.relationship("Candidate", backref="tally")
    election     = db.relationship("ElectionState", backref=db.backref("tally_results", lazy=True, cascade="all, delete-orphan"))


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id             = db.Column(db.Integer, primary_key=True)
    actor_id       = db.Column(db.Integer, nullable=True)
    actor_username = db.Column(db.String(80), nullable=True)
    action         = db.Column(db.String(80), nullable=False)
    details        = db.Column(db.Text, nullable=True)
    created_at     = db.Column(db.DateTime, server_default=db.func.now())
