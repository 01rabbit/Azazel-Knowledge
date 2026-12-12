import hashlib
import json
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from nacl.signing import SigningKey

from tools.oms_vault_poc import (
    LEDGER_DOMAIN, Destination, SampleNote, Snapshot, _export_at_checkpoint, snapshot_digest,
)


def signed_inputs(snapshots: dict[str, Snapshot]) -> dict:
    signer = SigningKey.generate()
    ledger = json.dumps({key: snapshot_digest(value) for key, value in snapshots.items()}).encode()
    return dict(snapshots=snapshots, ledger=ledger, signature=signer.sign(LEDGER_DOMAIN + ledger).signature,
                trusted_key=signer.verify_key, current_ledger_sha256=hashlib.sha256(ledger).hexdigest())


def export_sample(parent: Path, outcomes: tuple[str, ...], generation: int, at: datetime) -> Path:
    snapshot = Snapshot(generation, at, tuple(
        SampleNote(value, "public", frozenset({"sample"})) for value in outcomes
    ))
    return _export_at_checkpoint("sample", "sample", **signed_inputs({"sample": snapshot}),
                           destinations={"sample": Destination(parent, frozenset({"public"}))})


def test_sample_vault(tmp_path: Path) -> None:
    vault = export_sample(tmp_path, ("observed",), 2, datetime(2026, 1, 1, tzinfo=UTC))
    assert vault.stat().st_mode & 0o077 == 0
    assert "[[Sample-001]]" in (vault / "Index.md").read_text()
    note = (vault / "Sample-001.md").read_text()
    assert "結果: 観測あり" in note
    assert "generation: 2" in note
    assert "2026-01-01T00:00:00+00:00" in note
    assert "sensitivity: synthetic" in note


def test_unapproved_content_creates_no_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        export_sample(tmp_path, ("observed", "![[private]]"), 1, datetime.now(UTC))
    assert list(tmp_path.iterdir()) == []


def test_snapshot_export_policy(tmp_path: Path) -> None:
    review = tmp_path / "review"
    archive = tmp_path / "archive"
    review.mkdir()
    archive.mkdir()
    both = frozenset({"review", "archive"})
    notes = (
        SampleNote("observed", "public", both),
        SampleNote("unknown", "internal", both),
        SampleNote("unknown", "public", frozenset({"archive"})),
        SampleNote("unknown", "unrecognized", both),
    )
    signed = signed_inputs({"fixture": Snapshot(4, datetime(2026, 1, 1, tzinfo=UTC), notes)})
    # A stored copy with identical contents still needs approval under its own ID.
    signed["snapshots"]["pending"] = signed["snapshots"]["fixture"]
    destinations = {
        "review": Destination(review, frozenset({"public", "unrecognized"})),
        "archive": Destination(archive, frozenset({"public", "internal"})),
    }

    def export(key: str, target: str) -> Path:
        return _export_at_checkpoint(key, target, **signed, destinations=destinations)

    for key, target in (("pending", "review"), ("fixture", str(archive))):
        with pytest.raises(ValueError):
            export(key, target)
    assert not list(review.iterdir()) and not list(archive.iterdir())
    for target, count in (("review", 1), ("archive", 3)):
        vault = export("fixture", target)
        assert vault.parent == destinations[target].directory
        names = [f"Sample-{i:03}" for i in range(1, count + 1)]
        assert {p.stem for p in vault.iterdir()} == {"Index", *names}
        index = (vault / "Index.md").read_text()
        assert index.split("# 索引\n\n")[1].splitlines() == [f"- [[{n}]]" for n in names]
        assert "観測あり" in (vault / "Sample-001.md").read_text()
        if target == "archive":
            assert "区分: internal" in (vault / "Sample-002.md").read_text()


def test_redirected_destination_is_rejected(tmp_path: Path) -> None:
    alias = tmp_path / "redirect"
    alias.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(ValueError):
        _export_at_checkpoint(
            "demo", "review",
            **signed_inputs({"demo": Snapshot(1, datetime.now(UTC), ())}),
            destinations={"review": Destination(alias, frozenset({"public"}))},
        )
    assert list(tmp_path.iterdir()) == [alias]

@pytest.mark.parametrize("change", ["ledger", "signature", "key", "content", "classification",
                                    "destinations", "generation", "timestamp"])
def test_tampering_creates_no_vault(tmp_path: Path, change: str) -> None:
    note = SampleNote("unknown", "internal", frozenset({"archive"}))
    snapshot = Snapshot(2, datetime(2026, 1, 1, tzinfo=UTC), (note,))
    signed = signed_inputs({"demo": snapshot})
    if change == "ledger":
        signed["ledger"] += b" "
    elif change == "signature":
        signed["signature"] = bytes(64)
    elif change == "key":
        signed["trusted_key"] = SigningKey.generate().verify_key
    elif change == "generation":
        signed["snapshots"]["demo"] = replace(snapshot, generation=3)
    elif change == "timestamp":
        signed["snapshots"]["demo"] = replace(snapshot, at=snapshot.at.replace(day=2))
    else:
        mutations = {"content": {"outcome": "observed"}, "classification": {"classification": "public"},
                     "destinations": {"destinations": frozenset({"review"})}}
        signed["snapshots"]["demo"] = replace(snapshot, notes=(replace(note, **mutations[change]),))
    with pytest.raises(ValueError, match="signature|digest"):
        _export_at_checkpoint("demo", "review", **signed,
                        destinations={"review": Destination(tmp_path, frozenset({"public"}))})
    assert list(tmp_path.iterdir()) == []

def test_revoked_approval_cannot_be_replayed(tmp_path: Path) -> None:
    signer = SigningKey.generate()
    snapshot = Snapshot(1, datetime(2026, 1, 1, tzinfo=UTC), ())
    old = json.dumps({"demo": snapshot_digest(snapshot)}).encode()
    current = b"{}"
    checkpoint = hashlib.sha256(current).hexdigest()
    for ledger, reason in ((old, "checkpoint"), (current, "not approved")):
        with pytest.raises(ValueError, match=reason):
            _export_at_checkpoint(
                "demo", "review", snapshots={"demo": snapshot}, ledger=ledger,
                signature=signer.sign(LEDGER_DOMAIN + ledger).signature,
                trusted_key=signer.verify_key, current_ledger_sha256=checkpoint,
                destinations={"review": Destination(tmp_path, frozenset({"public"}))},
            )
        assert list(tmp_path.iterdir()) == []


def test_checkpoint_survives_process_restart(tmp_path: Path) -> None:
    script = Path(__file__).resolve().parents[2] / "tools/oms_vault_poc.py"
    fixture = script.with_name("oms_vault_demo")
    review = tmp_path / "review"
    review.mkdir()

    def run(*options: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(script), str(tmp_path), "--state-dir", str(tmp_path / "state"),
             "--witness-dir", str(tmp_path / "independent"), *options],
            capture_output=True, text=True, check=False,
        )

    assert run().returncode != 0
    assert run("--init-checkpoint").returncode == 0
    assert run().returncode == 0
    original = list(review.iterdir())
    assert len(original) == 1
    restored = tmp_path / "ledger.json"
    restored_sig = tmp_path / "ledger.sig"
    active = ("--ledger", str(restored), "--signature", str(restored_sig))
    restored.write_bytes((fixture / "revoked.json").read_bytes())
    restored_sig.write_bytes((fixture / "revoked.sig").read_bytes())
    update = (*active, "--advance-checkpoint", str(fixture / "revoke-transition.sig"))
    database = tmp_path / "state/checkpoint.sqlite3"
    backup = database.read_bytes()
    assert run(*update).returncode == 0
    assert run(*update).returncode != 0
    assert run("--init-checkpoint").returncode == 0
    assert "differs from trusted checkpoint" in run().stderr
    assert "snapshot digest is not approved" in run(*active).stderr
    assert list(review.iterdir()) == original

    # Restore the pre-revocation DB, ledger and signature; every run starts a fresh process.
    database.write_bytes(backup)
    restored.write_bytes((fixture / "approvals.json").read_bytes())
    restored_sig.write_bytes((fixture / "approvals.sig").read_bytes())
    for options in (active, ("--init-checkpoint",), update):
        result = run(*options)
        assert result.returncode != 0 and "independent witness" in result.stderr
    witness = tmp_path / "independent/witness.sqlite3"
    witness.unlink()
    assert run(*active).returncode != 0
    assert run("--init-checkpoint").returncode != 0
    assert not witness.exists()
    assert list(review.iterdir()) == original
