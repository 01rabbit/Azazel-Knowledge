"""Process-level serialization and recovery checks for the synthetic vault."""

import hashlib
import json
import multiprocessing
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from multiprocessing.connection import Connection
from pathlib import Path
from unittest.mock import patch

import pytest
from nacl.signing import SigningKey

from tools import oms_vault_poc as oms


class Demo:
    def __init__(self, root: Path, signer: SigningKey, ledger: bytes, snapshot: oms.Snapshot):
        self.db = root / "state/checkpoint.db"
        self.witness = root / "trusted/head.db"
        self.review = root / "review"
        self.review.mkdir()
        self.snapshot = snapshot
        self.signer = signer
        self.ledger = ledger
        self.parent = hashlib.sha256(ledger).digest()
        with oms.checkpoint_transaction(self.db, self.witness, initialize=True):
            pass

    def export(self) -> None:
        oms.export_snapshot(
            "sample", "review", database=self.db, witness=self.witness,
            snapshots={"sample": self.snapshot}, ledger=self.ledger,
            signature=self.signer.sign(oms.LEDGER_DOMAIN + self.ledger).signature,
            trusted_key=self.signer.verify_key,
            destinations={"review": oms.Destination(self.review, frozenset({"public"}))},
        )

    def update(self, ledger: bytes = b"{}") -> None:
        message = oms.UPDATE_DOMAIN + self.parent + hashlib.sha256(ledger).digest()
        oms.advance_checkpoint(self.db, self.witness, ledger, self.signer.sign(message).signature,
                               self.signer.verify_key)

    def assert_heads(self, ledger: bytes) -> None:
        expected = hashlib.sha256(ledger).hexdigest()
        for path, query in ((self.db, "SELECT digest FROM checkpoints ORDER BY seq DESC LIMIT 1"),
                            (self.witness, "SELECT digest FROM head WHERE id=1")):
            with closing(sqlite3.connect(path)) as db:
                assert db.execute(query).fetchone() == (expected,)


@pytest.fixture
def demo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Demo:
    note = oms.SampleNote("observed", "public", frozenset({"review"}))
    snapshot = oms.Snapshot(1, datetime(2026, 1, 1, tzinfo=UTC), (note,))
    ledger = json.dumps({"sample": oms.snapshot_digest(snapshot)}).encode()
    monkeypatch.setattr(oms, "GENESIS", hashlib.sha256(ledger).hexdigest())
    return Demo(tmp_path, SigningKey.generate(), ledger, snapshot)


def worker(operation: Callable[[], None], channel: Connection, pause: bool) -> None:
    connect = sqlite3.connect
    transaction = oms.checkpoint_transaction

    def traced_connect(*args, **kwargs) -> sqlite3.Connection:
        db = connect(*args, **kwargs)
        db.set_trace_callback(lambda sql: channel.send("begin") if sql == "BEGIN IMMEDIATE" else None)
        return db

    @contextmanager
    def before_commit(*args, **kwargs) -> Iterator[sqlite3.Connection]:
        with transaction(*args, **kwargs) as db:
            yield db
            if pause:
                channel.send("before commit")
                channel.recv()

    with patch.object(sqlite3, "connect", traced_connect), patch.object(oms, "checkpoint_transaction", before_commit):
        try:
            operation()
        except Exception as exc:
            channel.send((type(exc).__name__, str(exc)))
        else:
            channel.send(("ok", ""))


@contextmanager
def running(operation: Callable[[], None], *, pause: bool = False) -> Iterator[tuple]:
    ctx = multiprocessing.get_context("fork")
    parent, child = ctx.Pipe()
    proc = ctx.Process(target=worker, args=(operation, child, pause))
    proc.start()
    child.close()
    try:
        yield proc, parent
    finally:
        if proc.is_alive():
            proc.kill()
        proc.join(5)
        parent.close()
        proc.close()


def receive(channel: Connection):
    assert channel.poll(5), "worker did not reach expected step"
    return channel.recv()


def compete(first: Callable[[], None], second: Callable[[], None]) -> tuple:
    with running(first, pause=True) as (_, holder):
        assert receive(holder) == "begin"
        assert receive(holder) == "before commit"
        with running(second) as (_, waiter):
            assert receive(waiter) == "begin"
            holder.send("commit")
            return receive(holder), receive(waiter)


@pytest.mark.parametrize("export_first", [True, False])
def test_export_revocation_race(demo: Demo, export_first: bool) -> None:
    first, second = (demo.export, demo.update) if export_first else (demo.update, demo.export)
    winner, follower = compete(first, second)
    assert winner == ("ok", "")
    assert follower == (("ok", "") if export_first else ("ValueError", "approval ledger differs from trusted checkpoint"))
    demo.assert_heads(b"{}")
    with pytest.raises(ValueError, match="trusted checkpoint"):
        demo.export()
    vaults = list(demo.review.iterdir())
    assert len(vaults) == int(export_first)
    if vaults:
        assert "[[Sample-001]]" in (vaults[0] / "Index.md").read_text()


def test_competing_signed_updates(demo: Demo) -> None:
    winner, rejected = compete(demo.update, lambda: demo.update(b'{"other":"new"}'))
    assert winner == ("ok", "")
    assert rejected[0] == "BadSignatureError"
    demo.assert_heads(b"{}")
    with closing(sqlite3.connect(demo.db)) as db:
        assert db.execute("SELECT COUNT(*) FROM checkpoints").fetchone() == (2,)


def test_corrupt_witness_blocks_export(demo: Demo) -> None:
    demo.witness.write_bytes(b"damaged synthetic database")
    with pytest.raises(sqlite3.DatabaseError):
        demo.export()
    assert not list(demo.review.iterdir())


def test_failed_witness_write_rolls_back(demo: Demo) -> None:
    with closing(sqlite3.connect(demo.witness)) as db, db:
        db.execute("CREATE TRIGGER fail_update BEFORE UPDATE ON head BEGIN SELECT RAISE(ABORT, 'write failed'); END")
    with pytest.raises(sqlite3.IntegrityError, match="write failed"):
        demo.update()
    demo.assert_heads(demo.ledger)
    demo.export()
    assert len(list(demo.review.iterdir())) == 1


def test_killed_update_recovers_both_databases(demo: Demo) -> None:
    with running(demo.update, pause=True) as (proc, channel):
        assert receive(channel) == "begin"
        assert receive(channel) == "before commit"
        proc.kill()
        proc.join(5)
        assert proc.exitcode == -9
    demo.assert_heads(demo.ledger)
    demo.export()
    demo.update()
    demo.assert_heads(b"{}")
