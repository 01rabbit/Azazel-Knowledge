"""OMS-004 v1 detached Ed25519 signatures for immutable cards and commit manifests.

Sign domain (ASCII including its final NUL) followed by payload. SHA-256
references hash payload alone. Cards retain their exact validated UTF-8/LF
bytes. Manifest keys are ASCII and sorted recursively, without whitespace or
trailing LF. Objects map canonical memory UUIDs to the SHA-256 of active card
bytes. Approval and policy digests identify externally evaluated records.
Verification keys must be supplied independently by the caller.
"""

import hashlib
import json
import re
from uuid import UUID

from nacl.signing import SigningKey, VerifyKey

from azazel_knowledge.operational_memory.schema import parse_card

CARD_DOMAIN = b"azazel/oms/card/v1\0"
MANIFEST_DOMAIN = b"azazel/oms/manifest/v1\0"
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
_FIELDS = {"schema", "generation", "parent_digest", "objects", "approval_digest", "policy_digest"}


def _digest(value: object) -> None:
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("expected lowercase SHA-256")


def encode_manifest(manifest: dict) -> bytes:
    if not isinstance(manifest, dict) or set(manifest) != _FIELDS:
        raise ValueError("invalid OMS manifest fields")
    if manifest["schema"] != "azazel.operational-memory-manifest/v1":
        raise ValueError("unknown OMS manifest version")
    generation = manifest["generation"]
    if type(generation) is not int or not 1 <= generation <= 2**53 - 1:
        raise ValueError("invalid generation")
    if generation == 1:
        if manifest["parent_digest"] is not None:
            raise ValueError("genesis cannot have a parent")
    else:
        _digest(manifest["parent_digest"])
    _digest(manifest["approval_digest"])
    _digest(manifest["policy_digest"])
    objects = manifest["objects"]
    if not isinstance(objects, dict) or len(objects) > 10_000:
        raise ValueError("invalid OMS object map")
    for memory_id, digest in objects.items():
        if not isinstance(memory_id, str) or str(UUID(memory_id)) != memory_id:
            raise ValueError("expected canonical memory UUID")
        _digest(digest)
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")


def sign_card(raw: bytes, key: SigningKey) -> bytes:
    parse_card(raw)
    return key.sign(CARD_DOMAIN + raw).signature


def verify_card(raw: bytes, signature: bytes, key: VerifyKey) -> tuple[dict, str]:
    if len(raw) > 65536:
        raise ValueError("oversized OMS card")
    key.verify(CARD_DOMAIN + raw, signature)
    return parse_card(raw)


def sign_manifest(manifest: dict, key: SigningKey) -> tuple[bytes, bytes]:
    raw = encode_manifest(manifest)
    return raw, key.sign(MANIFEST_DOMAIN + raw).signature


def verify_manifest(raw: bytes, signature: bytes, key: VerifyKey) -> dict:
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError("oversized OMS manifest")
    key.verify(MANIFEST_DOMAIN + raw, signature)
    try:
        manifest = json.loads(raw.decode("ascii"))
    except RecursionError as exc:
        raise ValueError("nested OMS manifest") from exc
    # Exact equality also rejects duplicate keys and alternative escapes.
    if encode_manifest(manifest) != raw:
        raise ValueError("noncanonical OMS manifest")
    return manifest


def verify_member(manifest: dict, raw: bytes, signature: bytes, key: VerifyKey) -> tuple[dict, str]:
    """Check a card against a manifest already returned by verify_manifest."""
    card, body = verify_card(raw, signature, key)
    if manifest["objects"].get(card["memory_id"]) != hashlib.sha256(raw).hexdigest():
        raise ValueError("card not selected by manifest")
    return card, body
