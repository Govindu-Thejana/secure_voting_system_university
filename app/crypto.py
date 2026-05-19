import base64
import hashlib
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from flask import current_app

from app.models import VoteCommitment

GENESIS_CHAIN = "0" * 64
FERNET_PREFIX = "fernet:"


def generate_election_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem.decode("utf-8"), pub_pem.decode("utf-8")


def _derive_fernet_key(secret: str) -> bytes:
    """Create a valid Fernet key from any passphrase-like string."""
    digest = hashlib.sha256(secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def _get_fernet() -> Fernet:
    # Use a dedicated election-key password in real deployment.
    # The demo fallback keeps the app easy to run, but should not be used in production.
    secret = os.environ.get("ELECTION_PRIVATE_KEY_PASSWORD") or current_app.config.get(
        "ELECTION_PRIVATE_KEY_PASSWORD", "securevote-demo-election-key-change-me"
    )
    return Fernet(_derive_fernet_key(secret))


def protect_private_key(private_key_pem: str) -> str:
    encrypted = _get_fernet().encrypt(private_key_pem.encode("utf-8")).decode("utf-8")
    return FERNET_PREFIX + encrypted


def reveal_private_key(stored_private_key: str) -> str:
    if not stored_private_key:
        raise ValueError("Election private key is missing")
    if stored_private_key.startswith(FERNET_PREFIX):
        token = stored_private_key[len(FERNET_PREFIX):].encode("utf-8")
        return _get_fernet().decrypt(token).decode("utf-8")
    # Backward compatibility for old demo databases that stored plaintext keys.
    return stored_private_key


def decrypt_vote(stored_private_key, encrypted_vote_b64):
    private_key_pem = reveal_private_key(stored_private_key)
    private_key = serialization.load_pem_private_key(
        private_key_pem.encode("utf-8"),
        password=None,
    )
    # JSEncrypt returns Base64-encoded PKCS#1 v1.5 ciphertext.
    encrypted_bytes = base64.b64decode(encrypted_vote_b64, validate=True)
    decrypted = private_key.decrypt(encrypted_bytes, padding.PKCS1v15())
    return decrypted.decode("utf-8")


def sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def extend_chain(vote_hash: str, previous_chain_hash: str) -> str:
    return sha256(f"{vote_hash}:{previous_chain_hash}")


def get_last_chain_hash(election_id: int) -> str:
    last = VoteCommitment.query.filter_by(election_id=election_id).order_by(VoteCommitment.id.desc()).first()
    return last.chain_hash if last else GENESIS_CHAIN


def get_chain_head(election_id: int) -> str:
    return get_last_chain_hash(election_id)


def verify_hash_chain(election_id: int) -> bool:
    """Verify both the vote hash and the chain link for every commitment."""
    commitments = VoteCommitment.query.filter_by(election_id=election_id).order_by(VoteCommitment.id).all()
    prev = GENESIS_CHAIN
    seen_hashes = set()

    for c in commitments:
        recalculated_vote_hash = sha256(c.encrypted_vote)
        if c.vote_hash != recalculated_vote_hash:
            return False
        if c.vote_hash in seen_hashes:
            return False
        seen_hashes.add(c.vote_hash)

        expected_chain_hash = extend_chain(c.vote_hash, prev)
        if c.chain_hash != expected_chain_hash:
            return False
        prev = c.chain_hash

    return True
