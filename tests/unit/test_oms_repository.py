import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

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
