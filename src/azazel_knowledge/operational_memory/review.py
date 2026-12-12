"""Local review and evidence decisions for the isolated, synthetic OMS repository.

The caller supplies an authenticated reviewer and commissioned review inputs;
source card status and imported approvals cannot grant a local decision.
"""

import hashlib
import json
import re
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Iterator

from .schema import parse_card

TRANSITIONS = {
    "candidate": {"quarantined"},
    "quarantined": {"verified", "rejected"},
    "verified": {"disputed", "stale", "superseded", "revoked"},
    "disputed": {"revoked", "superseded"},
    "stale": {"revoked", "superseded"},
}


class ReviewStore:
    def __init__(self, path: Path):
        self.path = path

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def initialize(self) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS evidence(origin TEXT, epoch TEXT, id TEXT, digest TEXT,
                    state TEXT NOT NULL, PRIMARY KEY(origin,epoch,id));
                CREATE TABLE IF NOT EXISTS candidates(digest TEXT PRIMARY KEY, id TEXT, revision INTEGER,
                    state TEXT NOT NULL, level INTEGER NOT NULL DEFAULT 0);
                CREATE INDEX IF NOT EXISTS candidate_revision ON candidates(id, revision);
                CREATE TABLE IF NOT EXISTS decisions(seq INTEGER PRIMARY KEY, digest TEXT, actor TEXT,
                    state TEXT NOT NULL, level INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS drafts(digest TEXT PRIMARY KEY, raw BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS ingestion(token TEXT PRIMARY KEY, digest TEXT NOT NULL);
            """)

    def register(self, raw: bytes) -> str:
        card, _ = parse_card(raw)
        if card["classification"] != "synthetic":
            raise ValueError("isolated review accepts synthetic data")
        digest = hashlib.sha256(raw).hexdigest()
        with self.transaction() as db:
            db.execute("INSERT OR IGNORE INTO candidates(digest,id,revision,state) VALUES (?,?,?,'candidate')",
                       (digest, card["memory_id"], card["revision"]))
        return digest

    def observe(self, origin: str, epoch: str, ref: dict, generator_version: str, memory_type: str) -> str:
        """Record availability and deterministic ingestion token, never raw evidence."""
        with self.transaction() as db:
            return self._observe(db, origin, epoch, ref, generator_version, memory_type)

    @staticmethod
    def _observe(db: sqlite3.Connection, origin: str, epoch: str, ref: dict,
                 generator_version: str, memory_type: str) -> str:
        key = (origin, epoch, ref["evidence_id"])
        digest, state = ref["content_digest"], ref["availability"]
        if not re.fullmatch("[0-9a-f]{64}", digest) or state not in {"available", "missing", "expired", "unknown"}:
            raise ValueError("invalid evidence")
        token = hashlib.sha256(json.dumps([*key, digest, generator_version, memory_type],
                                         separators=(",", ":")).encode()).hexdigest()
        old = db.execute("SELECT digest,state FROM evidence WHERE origin=? AND epoch=? AND id=?", key).fetchone()
        if old and old[1] in {"expired", "conflict"}:
            return old[1]
        if old and old[0] != digest:
            db.execute("UPDATE evidence SET state='conflict' WHERE origin=? AND epoch=? AND id=?", key)
            return "conflict"
        db.execute("INSERT INTO evidence VALUES (?,?,?,?,?) ON CONFLICT(origin,epoch,id) DO UPDATE SET state=excluded.state",
                   (*key, digest, state))
        inserted = db.execute("INSERT OR IGNORE INTO ingestion VALUES (?,?)", (token, digest)).rowcount
        return "recorded" if inserted else "duplicate"

    def ingest(self, raw: bytes) -> str:
        """Atomically retain the candidate reference and its one evidence token before acknowledging."""
        card, _ = parse_card(raw)
        refs = card["provenance"]["evidence_refs"]
        if card["classification"] != "synthetic" or card["memory_type"] != "episodic" or len(refs) != 1:
            raise ValueError("unsupported ingestion profile")
        origin = card["origin"]
        digest = hashlib.sha256(raw).hexdigest()
        with self.transaction() as db:
            status = self._observe(db, origin["node_id"], origin["deployment_epoch"], refs[0],
                                   card["provenance"]["generator_version"], card["memory_type"])
            db.execute("INSERT OR IGNORE INTO candidates(digest,id,revision,state) VALUES (?,?,?,'candidate')",
                       (digest, card["memory_id"], card["revision"]))
            db.execute("INSERT OR IGNORE INTO drafts VALUES (?, ?)", (digest, raw))
            return status

    def decide(self, raw: bytes, *, expected: str, target: str, actor: str, level: int = 0,
               corroborated: bool = False, execution_confirmed: bool = False,
               commissioned: bool = False, negative_tests_passed: bool = False,
               repeated_independent: bool = False, outcome_confirmed: bool = False) -> None:
        card, _ = parse_card(raw)
        digest = hashlib.sha256(raw).hexdigest()
        if not actor or target not in TRANSITIONS.get(expected, ()):
            raise ValueError("invalid local review transition")
        with self.transaction() as db:
            if target == "verified":
                if type(level) is not int or not 1 <= level <= 3 or not evidence_current(db, card):
                    raise ValueError("insufficient evidence")
                if ((level >= 2 or card["memory_type"] == "semantic") and corroborated is not True
                        or level == 3 and (negative_tests_passed is not True or repeated_independent is not True)
                        or card["memory_type"] == "procedural" and (execution_confirmed is not True or outcome_confirmed is not True)
                        or card["memory_type"] == "environment" and commissioned is not True):
                    raise ValueError("validation criteria unmet")
                conflict = db.execute("SELECT 1 FROM candidates WHERE id=? AND revision=? AND digest<>?",
                                      (card["memory_id"], card["revision"], digest)).fetchone()
                if conflict:
                    raise ValueError("conflicting revision")
            elif level != 0:
                raise ValueError("nonverified decision has no validation level")
            if not db.execute("UPDATE candidates SET state=?,level=? WHERE digest=? AND state=?",
                              (target, level, digest, expected)).rowcount:
                raise ValueError("stale review decision")
            db.execute("INSERT INTO decisions(digest,actor,state,level) VALUES (?,?,?,?)",
                       (digest, actor, target, level))


def evidence_current(db: sqlite3.Connection, card: dict) -> bool:
    origin = card["origin"]
    refs = card["provenance"]["evidence_refs"]
    for ref in refs:
        row = db.execute("SELECT digest,state FROM evidence WHERE origin=? AND epoch=? AND id=?",
                         (origin["node_id"], origin["deployment_epoch"], ref["evidence_id"])).fetchone()
        if row != (ref["content_digest"], "available"):
            return False
    return bool(refs)


def local_level(db: sqlite3.Connection, card: dict, digest: str) -> int:
    """Withhold equivocated revisions even when the conflict arrives after review."""
    row = db.execute("""SELECT level FROM candidates c WHERE digest=? AND state='verified'
        AND NOT EXISTS (SELECT 1 FROM candidates other WHERE other.id=c.id
        AND other.revision=c.revision AND other.digest<>c.digest)""", (digest,)).fetchone()
    return row[0] if row and evidence_current(db, card) else 0
