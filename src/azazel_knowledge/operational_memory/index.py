"""Disposable OMS-007 index for synthetic repository snapshots.

Explicitly rebuild after a commit. Candidate references are internal inputs to
future retrieval and policy evaluation, not authorized search results.
"""

import fcntl
import os
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from .repository import Repository, _directory


class IndexUnavailable(ValueError):
    """Missing, stale or invalid derived index; rebuild from the repository."""


@dataclass(frozen=True)
class Candidates:
    generation: int
    manifest_digest: str | None
    references: tuple[tuple[str, int, str], ...]
    truncated: bool


def _trigram(db: sqlite3.Connection) -> bool:
    try:
        db.execute("CREATE VIRTUAL TABLE terms USING fts5(title,body,tokenize='trigram case_sensitive 1')")
    except sqlite3.OperationalError as exc:
        if "no such module: fts5" in str(exc) or "no such tokenizer: trigram" in str(exc):
            return False
        raise
    return True


def _body(raw: bytes) -> str:
    return raw.split(b"\n---\n", 1)[1].decode("utf-8")


def rebuild_index(repo: Repository) -> None:
    with _directory(repo.root) as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        digest, head = repo._head()
        directory = repo.root / "index"
        directory.mkdir(mode=0o700, exist_ok=True)
        os.fsync(lock)
        with tempfile.NamedTemporaryFile(dir=directory, suffix=".pending", delete=False) as file:
            staging = Path(file.name)
        try:
            with closing(sqlite3.connect(staging)) as db, db:
                db.execute("""CREATE TABLE memory_index(
                    memory_id TEXT PRIMARY KEY, revision INTEGER, object_digest TEXT, type TEXT,
                    status TEXT, validation_level INTEGER, environment_id TEXT, service_class TEXT,
                    title TEXT, body TEXT, reviewed_at TEXT, expires_at TEXT)""")
                db.execute("CREATE VIEW active_revision AS SELECT memory_id,revision FROM memory_index")
                db.execute("CREATE TABLE index_meta(generation INTEGER,manifest_digest TEXT,trigram INTEGER)")
                trigram = _trigram(db)
                for memory_id, object_digest in sorted(head["objects"].items()):
                    raw, card = repo._card(head, memory_id)
                    title, body = card["title"], _body(raw)
                    row = db.execute(
                        "INSERT INTO memory_index VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        (memory_id, card["revision"], object_digest, card["memory_type"], card["status"],
                         card["validation_level"], card["scope"]["environment_id"], card["scope"]["service_class"],
                         title, body, card["validity"]["reviewed_at"], card["validity"]["expires_at"]),
                    )
                    if trigram:
                        db.execute("INSERT INTO terms(rowid,title,body) VALUES (?,?,?)", (row.lastrowid, title, body))
                db.execute("INSERT INTO index_meta VALUES (?,?,?)", (head["generation"], digest, trigram))
            os.replace(staging, directory / "memory.sqlite3")
            with _directory(directory) as fd:
                os.fsync(fd)
        finally:
            staging.unlink(missing_ok=True)


def search_candidates(repo: Repository, term: str, *, environment_id: str, service_class: str,
                      limit: int = 100) -> Candidates:
    """Literal case-sensitive substring search within an exact scope."""
    if not isinstance(term, str) or not 1 <= len(term) <= 256 or "\0" in term:
        raise ValueError("invalid search term")
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("invalid candidate limit")
    with _directory(repo.root) as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        digest, head = repo._head()
        uri = (repo.root / "index/memory.sqlite3").absolute().as_uri() + "?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True)) as db:
                meta = db.execute("SELECT generation,manifest_digest,trigram FROM index_meta").fetchall()
                if len(meta) != 1 or meta[0][:2] != (head["generation"], digest):
                    raise IndexUnavailable("index does not match CURRENT")
                sql = """SELECT memory_id,revision,object_digest FROM memory_index
                         WHERE environment_id=? AND service_class=?"""
                params = [environment_id, service_class]
                if meta[0][2] and len(term) >= 3:
                    sql += " AND rowid IN (SELECT rowid FROM terms WHERE terms MATCH ?)"
                    params.append('"' + term.replace('"', '""') + '"')
                sql += " AND (instr(title,?) OR instr(body,?)) ORDER BY memory_id LIMIT ?"
                rows = db.execute(sql, (*params, term, term, limit + 1)).fetchall()
        except sqlite3.Error as exc:
            raise IndexUnavailable("index unavailable; rebuild required") from exc
        for memory_id, revision, object_digest in rows:
            if head["objects"].get(memory_id) != object_digest or memory_id not in head["objects"]:
                raise IndexUnavailable("invalid indexed reference")
            raw, card = repo._card(head, memory_id)
            if (card["revision"] != revision or card["scope"]["environment_id"] != environment_id
                    or card["scope"]["service_class"] != service_class
                    or (term not in card["title"] and term not in _body(raw))):
                raise IndexUnavailable("indexed result differs from signed card")
        return Candidates(head["generation"], digest, tuple(rows[:limit]), len(rows) > limit)
