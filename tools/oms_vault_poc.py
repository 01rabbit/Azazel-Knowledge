"""OMS-015 isolated demo. Run with a private output parent to create a sample vault."""

import argparse
import hashlib
import json
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

# Synthetic fixture vocabulary only. Real OMS records require separate export admission.
OUTCOMES = {"observed": "観測あり", "unknown": "結果不明"}


@dataclass(frozen=True)
class SampleNote:
    outcome: str
    classification: str
    destinations: frozenset[str]


@dataclass(frozen=True)
class Snapshot:
    generation: int
    at: datetime
    notes: tuple[SampleNote, ...]


@dataclass(frozen=True)
class Destination:
    directory: Path
    classifications: frozenset[str]


LEDGER_DOMAIN = b"azazel/oms-015/synthetic-approvals/v1\0"


def snapshot_digest(snapshot: Snapshot) -> str:
    projection = {
        "generation": snapshot.generation,
        "at": snapshot.at.isoformat(),
        "notes": [
            [note.outcome, note.classification, sorted(note.destinations)]
            for note in snapshot.notes
        ],
    }
    data = json.dumps(projection, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(data).hexdigest()


GENESIS = "1ebe1b77907df96c9ee63c496cbe4d3250a0d4dbd057cb0d337dc81791be13ab"
UPDATE_DOMAIN = b"azazel/oms-015/checkpoint/v1\0"


@contextmanager
def checkpoint_transaction(database: Path, witness: Path, *, initialize: bool = False) -> Iterator[sqlite3.Connection]:
    """SQLite's multi-file commit requires on-disk rollback journals for both files."""
    if witness.resolve().is_relative_to(database.parent.resolve()):
        raise ValueError("witness must be outside the checkpoint directory")
    create = initialize and not database.exists() and not witness.exists()
    mode = "?mode=rwc" if create else "?mode=rw"
    if create:
        for path in (database, witness):
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(database.absolute().as_uri() + mode, uri=True)) as db, db:
        db.execute("ATTACH DATABASE ? AS witness", (witness.absolute().as_uri() + mode,))
        for schema in ("main", "witness"):
            if db.execute(f"PRAGMA {schema}.journal_mode").fetchone()[0] != "delete":
                raise ValueError("checkpoint requires rollback journals")
            db.execute(f"PRAGMA {schema}.synchronous=EXTRA")
        db.execute("BEGIN IMMEDIATE")
        if create:
            db.execute("CREATE TABLE checkpoints (seq INTEGER PRIMARY KEY, digest TEXT UNIQUE NOT NULL)")
            db.execute("CREATE TABLE witness.head (id INTEGER PRIMARY KEY CHECK(id=1), digest TEXT NOT NULL)")
            db.execute("INSERT INTO checkpoints VALUES (1, ?)", (GENESIS,))
            db.execute("INSERT INTO witness.head VALUES (1, ?)", (GENESIS,))
        current_digest(db)
        yield db


def current_digest(db: sqlite3.Connection) -> str:
    head = db.execute("SELECT digest FROM checkpoints ORDER BY seq DESC LIMIT 1").fetchone()
    witness = db.execute("SELECT digest FROM witness.head WHERE id=1").fetchone()
    if head is None or head != witness:
        raise ValueError("checkpoint differs from independent witness")
    return head[0]


def advance_checkpoint(database: Path, witness: Path, ledger: bytes, signature: bytes, trusted_key: VerifyKey) -> None:
    digest = hashlib.sha256(ledger).hexdigest()
    with checkpoint_transaction(database, witness) as db:
        parent = current_digest(db)
        trusted_key.verify(UPDATE_DOMAIN + bytes.fromhex(parent) + bytes.fromhex(digest), signature)
        db.execute("INSERT INTO checkpoints(digest) VALUES (?)", (digest,))
        db.execute("UPDATE witness.head SET digest=? WHERE id=1", (digest,))


def export_snapshot(snapshot_id: str, destination_id: str, *, database: Path, witness: Path,
                    snapshots: Mapping[str, Snapshot], ledger: bytes, signature: bytes,
                    trusted_key: VerifyKey, destinations: Mapping[str, Destination]) -> Path:
    with checkpoint_transaction(database, witness) as db:
        return _export_at_checkpoint(
            snapshot_id, destination_id, snapshots=snapshots, ledger=ledger, signature=signature,
            trusted_key=trusted_key, destinations=destinations, current_ledger_sha256=current_digest(db),
        )


def _export_at_checkpoint(
    snapshot_id: str,
    destination_id: str,
    *,
    snapshots: Mapping[str, Snapshot],
    ledger: bytes,
    signature: bytes,
    trusted_key: VerifyKey,
    current_ledger_sha256: str,
    destinations: Mapping[str, Destination],
) -> Path:
    """The operator pins the current ledger digest independently of the signed input."""
    try:
        trusted_key.verify(LEDGER_DOMAIN + ledger, signature)
    except BadSignatureError as exc:
        raise ValueError("invalid approval ledger signature") from exc
    if hashlib.sha256(ledger).hexdigest() != current_ledger_sha256:
        raise ValueError("approval ledger differs from trusted checkpoint")
    approvals = json.loads(ledger)
    snapshot = snapshots.get(snapshot_id)
    destination = destinations.get(destination_id)
    if snapshot is None or destination is None:
        raise ValueError("unknown approval or destination")
    if not isinstance(approvals, dict) or approvals.get(snapshot_id) != snapshot_digest(snapshot):
        raise ValueError("snapshot digest is not approved")
    directory = destination.directory
    if not directory.is_absolute() or directory.resolve(strict=True) != directory or not directory.is_dir():
        raise ValueError("destination must be a canonical existing directory")
    if len(snapshot.notes) > 100:
        raise ValueError("snapshot exceeds sample limit")
    permitted = tuple(
        note for note in snapshot.notes
        if note.classification in {"public", "internal"}
        and note.classification in destination.classifications
        and destination_id in note.destinations
    )
    return _write_vault(directory, permitted, snapshot.generation, snapshot.at)


def _write_vault(parent: Path, notes: tuple[SampleNote, ...], generation: int, at: datetime) -> Path:
    if type(generation) is not int or generation < 1 or at.tzinfo is None or at.utcoffset() is None:
        raise ValueError("expected positive generation and timezone-aware snapshot time")
    if len(notes) > 100 or any(note.outcome not in OUTCOMES for note in notes):
        raise ValueError("unsupported synthetic projection")

    stamp = at.astimezone(UTC).isoformat()
    properties = (
        f"---\ngeneration: {generation}\nsnapshot_time: '{stamp}'\n"
        "sensitivity: synthetic\ntags: [oms/sample]\n---\n\n"
        "合成データのスナップショット。運用判断には使用できません。\n\n"
    )
    vault = Path(tempfile.mkdtemp(prefix="oms-sample-", dir=parent))
    try:
        links = []
        for number, note in enumerate(notes, start=1):
            name = f"Sample-{number:03}"
            (vault / f"{name}.md").write_text(
                properties + f"# {name}\n\n区分: {note.classification}\n\n結果: {OUTCOMES[note.outcome]}\n", encoding="utf-8"
            )
            links.append(f"- [[{name}]]\n")
        (vault / "Index.md").write_text(properties + "# 索引\n\n" + "".join(links), encoding="utf-8")
    except BaseException:
        shutil.rmtree(vault)
        raise
    return vault


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "parent", type=Path,
        help="Operator-configured private fixture root containing review/ and archive/ directories",
    )
    parser.add_argument("--snapshot", default="demo-v1")
    parser.add_argument("--destination", default="review")
    parser.add_argument("--state-dir", type=Path, default=Path.home() / ".local/state/oms-vault-demo")
    parser.add_argument("--witness-dir", type=Path, default=Path.home() / ".local/state/oms-vault-witness",
                        help="Trusted storage outside the ledger and checkpoint restore set")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--init-checkpoint", action="store_true")
    action.add_argument("--advance-checkpoint", type=Path, metavar="TRANSITION_SIG")
    fixture = Path(__file__).with_name("oms_vault_demo")
    parser.add_argument("--ledger", type=Path, default=fixture / "approvals.json")
    parser.add_argument("--signature", type=Path, default=fixture / "approvals.sig")
    args = parser.parse_args()
    database = args.state_dir / "checkpoint.sqlite3"
    witness = args.witness_dir / "witness.sqlite3"
    if args.init_checkpoint:
        with checkpoint_transaction(database, witness, initialize=True):
            pass
        raise SystemExit(0)
    root = args.parent.absolute()
    destinations = {
        "review": Destination(root / "review", frozenset({"public"})),
        "archive": Destination(root / "archive", frozenset({"public", "internal"})),
    }
    notes = (
        SampleNote("observed", "public", frozenset({"review", "archive"})),
        SampleNote("unknown", "internal", frozenset({"review", "archive"})),
        SampleNote("unknown", "public", frozenset({"archive"})),
    )
    snapshots = {"demo-v1": Snapshot(1, datetime(2026, 1, 1, tzinfo=UTC), notes)}
    demo_verify_key = VerifyKey(bytes.fromhex("bc31184aeaeae381938ea48fdda9b9be09905c70309a65a92224abc8db457edf"))
    ledger = args.ledger.read_bytes()
    signature = bytes.fromhex(args.signature.read_text())
    if args.advance_checkpoint:
        demo_verify_key.verify(LEDGER_DOMAIN + ledger, signature)
        advance_checkpoint(database, witness, ledger, bytes.fromhex(args.advance_checkpoint.read_text()), demo_verify_key)
        raise SystemExit(0)
    print(export_snapshot(
        args.snapshot, args.destination, snapshots=snapshots,
        ledger=ledger,
        signature=signature,
        trusted_key=demo_verify_key, destinations=destinations,
        database=database, witness=witness,
    ))
