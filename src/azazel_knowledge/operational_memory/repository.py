"""OMS-005 isolated single-card commits in an operator-owned private directory.

A manifest selects the complete active map. This operation adds or advances one
card; removal, key rotation, audit and external rollback admission belong to
later gates. Readers pin CURRENT once and only follow immutable digest paths.
"""

import fcntl
import hashlib
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from nacl.signing import VerifyKey

from .signatures import MAX_MANIFEST_BYTES, verify_manifest, verify_member


@contextmanager
def _directory(path: Path) -> Iterator[int]:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield fd
    finally:
        os.close(fd)


def _read(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversized repository file")
    return data


def _publish(path: Path, data: bytes, *, immutable: bool = True) -> None:
    # Writers hold the directory lock. Retry also syncs a prior rename that
    # succeeded before an interrupted directory fsync.
    with _directory(path.parent) as directory:
        if immutable and path.exists():
            if _read(path, len(data)) != data:
                raise ValueError("immutable file differs")
        else:
            temporary = path.with_suffix(".pending")
            with temporary.open("wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        os.fsync(directory)


@dataclass(frozen=True)
class Repository:
    root: Path
    card_key: VerifyKey
    manifest_key: VerifyKey

    def initialize(self) -> None:
        """Commission a new empty directory; never reset an existing repository."""
        self.root.mkdir(mode=0o700)
        with _directory(self.root) as directory:
            for name in ("objects", "commits", "state"):
                (self.root / name).mkdir(mode=0o700)
            _publish(self.root / "state/CURRENT", b"genesis-pending\n")
            os.fsync(directory)
        with _directory(self.root.parent) as parent:
            os.fsync(parent)

    def _head(self) -> tuple[str | None, dict]:
        pointer = _read(self.root / "state/CURRENT", 65)
        if pointer == b"genesis-pending\n":
            return None, {"generation": 0, "objects": {}}
        if not re.fullmatch(b"[a-f0-9]{64}\n", pointer):
            raise ValueError("invalid CURRENT")
        digest = pointer[:-1].decode("ascii")
        head = self._manifest(digest)
        child = head
        while True:
            parent_digest = child["parent_digest"]
            parent = self._manifest(parent_digest) if parent_digest else {"generation": 0, "objects": {}}
            if child["generation"] != parent["generation"] + 1:
                raise ValueError("broken manifest generation chain")
            old, new = parent["objects"], child["objects"]
            changed = [key for key in new if new[key] != old.get(key)]
            if old.keys() - new.keys() or len(changed) != 1:
                raise ValueError("invalid single-card manifest transition")
            memory_id = changed[0]
            _, card = self._card(child, memory_id)
            previous = old.get(memory_id)
            revision = self._card(parent, memory_id)[1]["revision"] + 1 if previous else 1
            if (card["classification"] != "synthetic" or card["previous_digest"] != previous
                    or card["revision"] != revision):
                raise ValueError("broken card revision chain")
            if parent_digest is None:
                return digest, head
            child = parent

    def recover(self) -> str | None:
        """Verify the history pinned by CURRENT. Leave unreachable files for later GC."""
        digest, _ = self._head()
        return digest

    def _manifest(self, digest: str) -> dict:
        path = self.root / "commits" / digest
        raw = _read(path, MAX_MANIFEST_BYTES)
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("corrupt repository manifest")
        return verify_manifest(raw, _read(path.with_suffix(".sig"), 64), self.manifest_key)

    def _card(self, manifest: dict, memory_id: str) -> tuple[bytes, dict]:
        digest = manifest["objects"][memory_id]
        path = self.root / "objects" / digest
        raw = _read(path, 65536)
        card, _ = verify_member(manifest, raw, _read(path.with_suffix(".sig"), 64), self.card_key)
        if card["memory_id"] != memory_id:
            raise ValueError("stored identity mismatch")
        return raw, card

    def current_card(self, memory_id: str) -> bytes:
        _, head = self._head()
        return self._card(head, memory_id)[0]

    def commit(self, card_raw: bytes, card_sig: bytes, manifest_raw: bytes, manifest_sig: bytes) -> str:
        manifest = verify_manifest(manifest_raw, manifest_sig, self.manifest_key)
        card, _ = verify_member(manifest, card_raw, card_sig, self.card_key)
        if card["classification"] != "synthetic":
            raise ValueError("isolated repository accepts synthetic cards only")
        memory_id = card["memory_id"]
        digest = manifest["objects"][memory_id]
        commit_id = hashlib.sha256(manifest_raw).hexdigest()
        with _directory(self.root) as directory:
            fcntl.flock(directory, fcntl.LOCK_EX)
            parent, head = self._head()
            if parent == commit_id:
                self._card(head, memory_id)
                with _directory(self.root / "state") as state:
                    os.fsync(state)
                return commit_id
            if manifest["parent_digest"] != parent or manifest["generation"] != head["generation"] + 1:
                raise ValueError("manifest parent or generation conflict")
            if manifest["objects"] != head["objects"] | {memory_id: digest}:
                raise ValueError("unexpected changes to active cards")
            previous = head["objects"].get(memory_id)
            revision = self._card(head, memory_id)[1]["revision"] + 1 if previous else 1
            if card["revision"] != revision or card["previous_digest"] != previous:
                raise ValueError("card revision conflict")
            obj = self.root / "objects" / digest
            commit = self.root / "commits" / commit_id
            for path, payload in ((obj, card_raw), (obj.with_suffix(".sig"), card_sig),
                                  (commit, manifest_raw), (commit.with_suffix(".sig"), manifest_sig)):
                _publish(path, payload)
            _publish(self.root / "state/CURRENT", (commit_id + "\n").encode("ascii"), immutable=False)
            return commit_id
