"""Synthetic single-note Vault round trip. The Knowledge reviewer owns revision approval."""

import errno
import hashlib
import hmac
import json
import os
import tempfile
from pathlib import Path

from nacl.signing import VerifyKey

from .schema import parse_card
from .review import ReviewStore
from .repository import Repository
from .exchange import DOMAIN, TYPES


def _note(payload: bytes, signature: bytes, key: VerifyKey) -> bytes:
    if len(payload) > 512:
        raise ValueError("invalid view size")
    key.verify(DOMAIN + payload, signature)
    fields = json.loads(payload)
    # Only fixed labels and a numeric revision are rendered from the signed derivative.
    revision = fields["revision"]
    if type(revision) is not int or not 1 <= revision < 2**60:
        raise ValueError("invalid revision")
    kind = fields["kind"]
    if kind not in TYPES:
        raise ValueError("invalid memory type")
    return (f"# Synthetic observation\n\nMemory type: {kind}\n\nSnapshot revision {revision}\n\n"
            "## Proposed edit\n").encode()


def write_vault(parent: Path, payload: bytes, signature: bytes, key: VerifyKey, *,
                destination: str, accepted: set[tuple[str, str]]) -> Path:
    """Publish an immutable, content-addressed snapshot in a commissioned parent."""
    prefix = _note(payload, signature, key)
    release = hashlib.sha256(payload).hexdigest()
    if json.loads(payload)["destination"] != destination or (destination, release) not in accepted:
        raise ValueError("local release approval required")
    target = parent / release
    with tempfile.TemporaryDirectory(dir=parent) as temp:
        stage = Path(temp) / "vault"
        stage.mkdir()
        (stage / "Index.md").write_text("# Index\n\n[[Observation]]\n", encoding="utf-8")
        (stage / "Observation.md").write_bytes(prefix)
        # A duplicate publication preserves the already open Vault and its local edits.
        try:
            os.rename(stage, target)
        except OSError as exc:
            if exc.errno not in (errno.EEXIST, errno.ENOTEMPTY) or not target.is_dir():
                raise
    return target


def capture_proposal(review: ReviewStore, payload: bytes, signature: bytes, key: VerifyKey, edited: bytes) -> str:
    """Store only a proposal bound to its exact signed parent; never advance the release."""
    prefix = _note(payload, signature, key)
    if len(edited) > 8192 or not edited.startswith(prefix):
        raise ValueError("invalid edited note")
    text = edited[len(prefix):].decode("utf-8").strip()
    if not text or any(not ch.isprintable() and ch != "\n" for ch in text):
        raise ValueError("empty or invalid proposal")
    parent = hashlib.sha256(payload).hexdigest()
    digest = hashlib.sha256(payload + b"\0" + edited).hexdigest()
    with review.transaction() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS proposals(digest TEXT PRIMARY KEY, parent TEXT, body TEXT)""")
        db.execute("INSERT OR IGNORE INTO proposals VALUES (?,?,?)", (digest, parent, text))
    return digest


def proposed_revision(repo: Repository, identifier: str, review: ReviewStore, proposal: str,
                      payload: bytes, signature: bytes, key: VerifyKey, alias_key: bytes) -> bytes:
    """Materialize a candidate for the existing Knowledge review/sign/commit path."""
    _note(payload, signature, key)
    fields = json.loads(payload)
    current = repo.current_card(identifier)
    card, body = parse_card(current)
    digest = hashlib.sha256(current).hexdigest()
    alias = hmac.digest(alias_key, (fields["destination"] + "/" + identifier).encode(), "sha256").hex()
    binding = hmac.digest(alias_key, (alias + digest).encode(), "sha256").hex()
    if (card["classification"] != "synthetic" or fields["alias"] != alias
            or fields["source_binding"] != binding or fields["revision"] != card["revision"]):
        raise ValueError("stale proposal parent")
    with review.transaction() as db:
        row = db.execute("SELECT body FROM proposals WHERE digest=? AND parent=?",
                         (proposal, hashlib.sha256(payload).hexdigest())).fetchone()
        if row is None:
            raise ValueError("unknown proposal")
    # Quoted text cannot introduce a second card section. Vault export never renders raw body text.
    quoted = "\n".join("> " + line for line in row[0].splitlines())
    body = body.replace("## Lessons\n", "## Lessons\n" + quoted + "\n", 1)
    card.update(revision=card["revision"] + 1, previous_digest=digest, status="candidate", validation_level=0)
    raw = ("---\n" + json.dumps(card, sort_keys=True) + "\n---\n" + body).encode()
    review.register(raw)
    return raw
