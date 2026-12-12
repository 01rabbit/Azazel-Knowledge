import hashlib
import json
import os
import sqlite3
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

from azazel_knowledge.operational_memory import index
from azazel_knowledge.operational_memory.repository import Repository
from azazel_knowledge.operational_memory.signatures import sign_card, sign_manifest

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures/oms_signatures"
FIRST = (FIXTURE / "card.md").read_bytes()
MANIFEST = json.loads((FIXTURE / "manifest.json").read_bytes())
MEMORY_ID, FIRST_DIGEST = next(iter(MANIFEST["objects"].items()))


@pytest.fixture
def repo(tmp_path: Path) -> tuple:
    cards, commits = SigningKey.generate(), SigningKey.generate()
    store = Repository(tmp_path / "oms", cards.verify_key, commits.verify_key)
    store.initialize()
    return store, cards, commits


def packet(raw: bytes, manifest: dict, cards: SigningKey, commits: SigningKey) -> tuple[bytes, ...]:
    document, signature = sign_manifest(manifest, commits)
    return raw, sign_card(raw, cards), document, signature


def successor(parent: str, suffix: bytes, cards: SigningKey, commits: SigningKey) -> tuple[bytes, ...]:
    raw = FIRST.replace(b'"revision": 1', b'"revision": 2').replace(
        b'"previous_digest": null', f'"previous_digest": "{FIRST_DIGEST}"'.encode()) + suffix
    manifest = MANIFEST | {"objects": {MEMORY_ID: hashlib.sha256(raw).hexdigest()},
                           "generation": 2, "parent_digest": parent}
    return packet(raw, manifest, cards, commits)


def test_replay_and_competing_updates(repo: tuple) -> None:
    store, cards, commits = repo
    initial = packet(FIRST, MANIFEST, cards, commits)
    parent = store.commit(*initial)
    barrier = Barrier(2)
    def run(suffix: bytes) -> tuple:
        update = successor(parent, suffix, cards, commits)
        barrier.wait(timeout=5)
        try:
            return store.commit(*update), update
        except ValueError as exc:
            assert "conflict" in str(exc)
            return None, update
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(run, (b"A", b"B")))
    [(winner, update)] = [result for result in results if result[0]]
    before = {path for path in store.root.rglob("*")}
    assert store.commit(*update) == winner
    assert {path for path in store.root.rglob("*")} == before
    assert store.current_card(MEMORY_ID) == update[0]
    assert (store.root / "objects" / FIRST_DIGEST).read_bytes() == FIRST
    with pytest.raises(ValueError, match="conflict"):
        store.commit(*initial)


@pytest.mark.parametrize("stop", [1, 2, 3, 4, 5])
def test_interruption_before_publication(repo: tuple, monkeypatch: pytest.MonkeyPatch, stop: int) -> None:
    store, cards, commits = repo
    parent = store.commit(*packet(FIRST, MANIFEST, cards, commits))
    update = successor(parent, b"new", cards, commits)
    replace = os.replace
    calls = 0
    def interrupt(src: Path, dst: Path) -> None:
        nonlocal calls
        calls += 1
        if calls == stop:
            raise OSError("interrupted")
        replace(src, dst)
    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", interrupt)
        with pytest.raises(OSError, match="interrupted"):
            store.commit(*update)
    reopened = Repository(store.root, cards.verify_key, commits.verify_key)
    assert reopened.current_card(MEMORY_ID) == FIRST
    reopened.commit(*update)
    assert reopened.current_card(MEMORY_ID) == update[0]


def test_invalid_signature_revision_and_membership(repo: tuple) -> None:
    store, cards, commits = repo
    first = packet(FIRST, MANIFEST, cards, commits)
    parent = store.commit(*first)
    with pytest.raises(BadSignatureError):
        store.commit(FIRST, bytes(64), *first[2:])
    next_manifest = MANIFEST | {"generation": 2, "parent_digest": parent}
    with pytest.raises(ValueError, match="revision conflict"):
        store.commit(*packet(FIRST, next_manifest, cards, commits))
    extra = dict(MANIFEST["objects"])
    extra["99999999-9999-4999-8999-999999999998"] = FIRST_DIGEST
    with pytest.raises(ValueError, match="unexpected changes"):
        store.commit(*packet(FIRST, next_manifest | {"objects": extra}, cards, commits))
    (store.root / "objects" / FIRST_DIGEST).write_bytes(FIRST + b"x")
    with pytest.raises(BadSignatureError):
        store.current_card(MEMORY_ID)


def test_process_exit_before_current_and_retry(repo: tuple) -> None:
    from multiprocessing import get_context

    store, cards, commits = repo
    parent = store.commit(*packet(FIRST, MANIFEST, cards, commits))
    update = successor(parent, b"interrupted process", cards, commits)

    def child() -> None:
        replace = os.replace
        def exit_before_current(src: Path, dst: Path) -> None:
            if dst.name == "CURRENT":
                os._exit(93)
            replace(src, dst)
        os.replace = exit_before_current
        store.commit(*update)

    process = get_context("fork").Process(target=child)
    process.start()
    process.join(10)
    if process.is_alive():
        process.kill()
        process.join()
    assert process.exitcode == 93
    reopened = Repository(store.root, cards.verify_key, commits.verify_key)
    assert reopened.current_card(MEMORY_ID) == FIRST
    reopened.commit(*update)
    assert reopened.current_card(MEMORY_ID) == update[0]


def test_new_identity_preserves_other_active_card(repo: tuple) -> None:
    store, cards, commits = repo
    parent = store.commit(*packet(FIRST, MANIFEST, cards, commits))
    other_id = "99999999-9999-4999-8999-999999999998"
    other = FIRST.replace(MEMORY_ID.encode(), other_id.encode())
    objects = MANIFEST["objects"] | {other_id: hashlib.sha256(other).hexdigest()}
    manifest = MANIFEST | {"generation": 2, "parent_digest": parent, "objects": objects}
    store.commit(*packet(other, manifest, cards, commits))
    assert store.current_card(MEMORY_ID) == FIRST
    assert store.current_card(other_id) == other


@pytest.mark.parametrize("damage", ["parent-bytes", "parent-signature", "parent-missing", "old-card", "old-card-signature", "CURRENT"])
def test_recovery_refuses_damaged_history(repo: tuple, damage: str) -> None:
    store, cards, commits = repo
    parent = store.commit(*packet(FIRST, MANIFEST, cards, commits))
    update = successor(parent, b"revision two", cards, commits)
    head = store.commit(*update)
    reopened = Repository(store.root, cards.verify_key, commits.verify_key)
    assert reopened.recover() == head
    previous = store.root / "commits" / parent
    obj = store.root / "objects" / FIRST_DIGEST
    pointer = store.root / "state/CURRENT"
    if damage == "parent-missing":
        previous.unlink()
    else:
        target = {"parent-bytes": previous, "parent-signature": previous.with_suffix(".sig"),
                  "old-card": obj, "old-card-signature": obj.with_suffix(".sig"), "CURRENT": pointer}[damage]
        target.write_bytes(b"corrupt")
    before = pointer.read_bytes()
    for operation in (reopened.recover, lambda: reopened.current_card(MEMORY_ID), lambda: reopened.commit(*update)):
        with pytest.raises((ValueError, FileNotFoundError, BadSignatureError)):
            operation()
    assert pointer.read_bytes() == before


def test_recovery_ignores_unpublished_files(repo: tuple) -> None:
    store, cards, commits = repo
    assert store.recover() is None
    parent = store.commit(*packet(FIRST, MANIFEST, cards, commits))
    update = successor(parent, b"unpublished", cards, commits)
    orphan = store.root / "commits" / hashlib.sha256(update[2]).hexdigest()
    orphan.write_bytes(update[2])
    orphan.with_suffix(".sig").write_bytes(update[3])
    (store.root / "state/CURRENT.pending").write_bytes(orphan.name.encode())
    assert store.recover() == parent
    assert store.current_card(MEMORY_ID) == FIRST
    assert orphan.exists()


@pytest.mark.parametrize("invalid", ["generation", "unchanged", "revision"])
def test_valid_signature_cannot_hide_invalid_transition(repo: tuple, invalid: str) -> None:
    store, cards, commits = repo
    parent = store.commit(*packet(FIRST, MANIFEST, cards, commits))
    raw, sig, document, _ = successor(parent, b"second", cards, commits)
    changed = json.loads(document)
    if invalid == "generation":
        changed["generation"] = 3
    elif invalid == "unchanged":
        changed["objects"] = MANIFEST["objects"]
    else:
        raw = raw.replace(b'"revision": 2', b'"revision": 3')
        sig = sign_card(raw, cards)
        changed["objects"] = {MEMORY_ID: hashlib.sha256(raw).hexdigest()}
    obj = store.root / "objects" / hashlib.sha256(raw).hexdigest()
    obj.write_bytes(raw)
    obj.with_suffix(".sig").write_bytes(sig)
    document, signature = sign_manifest(changed, commits)
    path = store.root / "commits" / hashlib.sha256(document).hexdigest()
    path.write_bytes(document)
    path.with_suffix(".sig").write_bytes(signature)
    (store.root / "state/CURRENT").write_text(path.name + "\n")
    with pytest.raises(ValueError):
        store.recover()


def candidates(store: Repository, term: str = "点検メモ", limit: int = 100) -> index.Candidates:
    return index.search_candidates(store, term, environment_id="lab", service_class="notes", limit=limit)


def test_index_lifecycle(repo: tuple) -> None:
    store, cards, commits = repo
    with pytest.raises(index.IndexUnavailable):
        candidates(store)
    index.rebuild_index(store)
    assert candidates(store) == index.Candidates(0, None, (), False)
    parent = store.commit(*packet(FIRST, MANIFEST, cards, commits))
    with pytest.raises(index.IndexUnavailable):
        candidates(store)
    index.rebuild_index(store)
    assert candidates(store) == index.Candidates(1, parent, ((MEMORY_ID, 1, FIRST_DIGEST),), False)
    update = successor(parent, b"new text", cards, commits)
    latest = store.commit(*update)
    with pytest.raises(index.IndexUnavailable):
        candidates(store, "missing term")
    db = store.root / "index/memory.sqlite3"
    db.unlink()
    index.rebuild_index(store)
    assert candidates(store, "new text") == index.Candidates(
        2, latest, ((MEMORY_ID, 2, hashlib.sha256(update[0]).hexdigest()),), False)


@pytest.mark.parametrize("fallback", [False, True])
def test_literal_index_search(repo: tuple, monkeypatch: pytest.MonkeyPatch, fallback: bool) -> None:
    store, cards, commits = repo
    parent = store.commit(*packet(FIRST, MANIFEST, cards, commits))
    peer = "99999999-9999-4999-8999-999999999998"
    raw = FIRST.replace(MEMORY_ID.encode(), peer.encode()) + b'quoted "literal" %_'
    manifest = MANIFEST | {"generation": 2, "parent_digest": parent,
                           "objects": MANIFEST["objects"] | {peer: hashlib.sha256(raw).hexdigest()}}
    store.commit(*packet(raw, manifest, cards, commits))
    if fallback:
        monkeypatch.setattr(index, "_trigram", lambda db: False)
    index.rebuild_index(store)
    for term in ("点", "点検メモ"):
        result = candidates(store, term, 1)
        assert result.references[0][0] == peer and result.truncated
    for term in ('"literal"', "%_"):
        assert [row[0] for row in candidates(store, term).references] == [peer]
    assert not index.search_candidates(store, "点", environment_id="other", service_class="notes").references


def test_reject_index_tampering(repo: tuple) -> None:
    store, cards, commits = repo
    store.commit(*packet(FIRST, MANIFEST, cards, commits))
    index.rebuild_index(store)
    path = store.root / "index/memory.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE index_meta SET manifest_digest=?", ("0"*64,))
    with pytest.raises(index.IndexUnavailable):
        candidates(store)
    index.rebuild_index(store)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE memory_index SET title='偽'")
    with pytest.raises(index.IndexUnavailable):
        candidates(store, "偽")
    path.write_bytes(b"corrupt SQLite")
    with pytest.raises(index.IndexUnavailable):
        candidates(store)
    index.rebuild_index(store)
    assert candidates(store).references


def test_failed_index_rebuild_preserves_published_copy(repo: tuple, monkeypatch: pytest.MonkeyPatch) -> None:
    store, cards, commits = repo
    store.commit(*packet(FIRST, MANIFEST, cards, commits))
    index.rebuild_index(store)
    expected = candidates(store)
    def fail(src: Path, dest: Path) -> None:
        raise OSError("publish failed")
    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="publish failed"):
        index.rebuild_index(store)
    assert candidates(store) == expected
    assert not list((store.root / "index").glob("*.pending"))
