"""Single synthetic derivative per offline envelope; imported records remain quarantined."""

import fcntl
import gzip
import hashlib
import hmac
import io
import json
import re
import sqlite3
import tarfile
import zlib
from datetime import datetime

from nacl.signing import SigningKey, VerifyKey

from .review import ReviewStore, local_level
from .repository import Repository, _directory

DOMAIN = b"azazel/oms/synthetic-transfer/v1\0"
TYPES = {"reflective", "environment", "semantic", "episodic", "procedural"}


def export_derivative(repo: Repository, identifier: str, review: ReviewStore, *, destination: str,
                      grants: set[tuple[str, str, str]], alias_key: bytes, signer: SigningKey,
                      as_of: datetime) -> tuple[bytes, bytes]:
    """Trusted caller supplies an exact digest/destination grant and commissioned keys."""
    with review.transaction() as db, _directory(repo.root) as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        _, head = repo._head()
        raw, card = repo._card(head, identifier)
        return _derive(db, card, hashlib.sha256(raw).hexdigest(), destination, grants, alias_key, signer, as_of)


def _derive(db: sqlite3.Connection, card: dict, digest: str, destination: str, grants: set,
            alias_key: bytes, signer: SigningKey, as_of: datetime) -> tuple[bytes, bytes]:
    if (not re.fullmatch("[a-z0-9-]{1,48}", destination) or len(alias_key) < 32
            or (digest, "synthetic", destination) not in grants or as_of.tzinfo is None):
        raise ValueError("transfer denied")
    validity = card["validity"]
    if (card["classification"] != "synthetic" or card["export_policy"] != "review"
            or as_of < datetime.fromisoformat(validity["created_at"])
            or any(validity[k] and as_of >= datetime.fromisoformat(validity[k]) for k in ("expires_at", "review_after"))):
        raise ValueError("transfer denied")
    if local_level(db, card, digest) != 3:
        raise ValueError("transfer denied")
    alias = hmac.digest(alias_key, (destination + "/" + card["memory_id"]).encode(), "sha256").hex()
    derivative = dict(version=1, destination=destination, classification="synthetic", alias=alias,
                      revision=card["revision"], kind=card["memory_type"],
                      source_binding=hmac.digest(alias_key, (alias + digest).encode(), "sha256").hex())
    payload = json.dumps(derivative, sort_keys=True, separators=(",", ":")).encode()
    return payload, signer.sign(DOMAIN + payload).signature


def quarantine(payload: bytes, signature: bytes, trusted_key: VerifyKey, review: ReviewStore, *, destination: str) -> str:
    if len(payload) > 512:
        raise ValueError("oversized transfer")
    trusted_key.verify(DOMAIN + payload, signature)
    record = json.loads(payload)
    if (set(record) != {"version", "destination", "classification", "alias", "revision", "kind", "source_binding"}
            or json.dumps(record, sort_keys=True, separators=(",", ":")).encode() != payload
            or type(record["version"]) is not int or record["version"] != 1
            or record["classification"] != "synthetic" or record["destination"] != destination
            or not re.fullmatch("[a-z0-9-]{1,48}", destination)
            or not re.fullmatch("[0-9a-f]{64}", record["source_binding"])
            or not re.fullmatch("[0-9a-f]{64}", record["alias"]) or record["kind"] not in TYPES
            or type(record["revision"]) is not int or not 1 <= record["revision"] < 2**60):
        raise ValueError("invalid transfer")
    digest = hashlib.sha256(payload).hexdigest()
    with review.transaction() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS transfer(origin BLOB, alias TEXT, revision INTEGER,
                    digest TEXT, payload BLOB, PRIMARY KEY(origin,alias,revision,digest))""")
        key = (bytes(trusted_key), record["alias"], record["revision"])
        added = db.execute("INSERT OR IGNORE INTO transfer VALUES (?,?,?,?,?)", (*key, digest, payload)).rowcount
        count, = db.execute("SELECT count(*) FROM transfer WHERE origin=? AND alias=? AND revision=?", key).fetchone()
        if count > 1:
            return "conflict"
        return "quarantined" if added else "duplicate"


def _archive(payload: bytes, signature: bytes) -> bytes:
    if len(payload) > 512 or len(signature) != 64:
        raise ValueError("invalid transfer size")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in (("manifest.json", payload), ("manifest.sig", signature)):
            header = tarfile.TarInfo(name)
            header.size = len(data)
            archive.addfile(header, io.BytesIO(data))
    return buffer.getvalue()


def pack(payload: bytes, signature: bytes) -> bytes:
    return gzip.compress(_archive(payload, signature), mtime=0)


def unpack(blob: bytes, trusted_key: VerifyKey, review: ReviewStore, *, destination: str) -> str:
    """Fixed two-member USTAR profile. Never extract to the filesystem."""
    if len(blob) > 2048:
        raise ValueError("oversized archive")
    stream = zlib.decompressobj(wbits=31)
    raw = stream.decompress(blob, 10241)
    if len(raw) != 10240 or not stream.eof or stream.unused_data:
        raise ValueError("invalid archive size")
    # Fixed offsets avoid parsing attacker-controlled PAX metadata or following links.
    size = int(raw[124:136].rstrip(b"\0 "), 8)
    if not 0 < size <= 512:
        raise ValueError("invalid manifest size")
    payload, signature = raw[512:512 + size], raw[1536:1600]
    if raw != _archive(payload, signature):
        raise ValueError("noncanonical archive")
    return quarantine(payload, signature, trusted_key, review, destination=destination)
