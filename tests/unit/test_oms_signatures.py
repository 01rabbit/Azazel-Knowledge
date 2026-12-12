import hashlib
import json
from pathlib import Path

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from azazel_knowledge.operational_memory.signatures import (
    MANIFEST_DOMAIN, encode_manifest, sign_card, sign_manifest, verify_card, verify_manifest, verify_member,
)

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures/oms_signatures"
CARD = (FIXTURE / "card.md").read_bytes()
RAW = (FIXTURE / "manifest.json").read_bytes()
VECTOR = json.loads((FIXTURE / "vectors.json").read_bytes())
KEY = VerifyKey(bytes.fromhex(VECTOR["public_key"]))
TEST_SIGNER = SigningKey(bytes(range(32)))
CARD_SIG = bytes.fromhex(VECTOR["card_signature"])
MANIFEST_SIG = bytes.fromhex(VECTOR["manifest_signature"])


def test_golden_signatures_and_membership() -> None:
    manifest = verify_manifest(RAW, MANIFEST_SIG, KEY)
    assert hashlib.sha256(RAW).hexdigest() == VECTOR["manifest_sha256"]
    assert sign_manifest(dict(reversed(manifest.items())), TEST_SIGNER) == (RAW, MANIFEST_SIG)
    assert sign_card(CARD, TEST_SIGNER) == CARD_SIG
    card, _ = verify_member(manifest, CARD, CARD_SIG, KEY)
    assert card["memory_id"] in manifest["objects"]


def test_distinct_card_bytes_and_domains() -> None:
    altered = CARD + b"\n"
    for raw, signature in ((altered, CARD_SIG), (CARD, MANIFEST_SIG)):
        with pytest.raises(BadSignatureError):
            verify_card(raw, signature, KEY)
    with pytest.raises(BadSignatureError):
        verify_manifest(RAW, MANIFEST_SIG, SigningKey.generate().verify_key)
    with pytest.raises(ValueError, match="not selected"):
        verify_member(json.loads(RAW), altered, sign_card(altered, TEST_SIGNER), KEY)


@pytest.mark.parametrize("raw", [RAW + b"\n", RAW.replace(b'"generation":1', b'"generation":1,"generation":1')])
def test_signed_noncanonical_bytes_rejected(raw: bytes) -> None:
    with pytest.raises(ValueError, match="noncanonical"):
        verify_manifest(raw, TEST_SIGNER.sign(MANIFEST_DOMAIN + raw).signature, KEY)


@pytest.mark.parametrize("changes", [
    {"generation": True}, {"generation": 2}, {"parent_digest": "0"*64},
    {"schema": "other"}, {"approval_digest": "ABC"}, {"objects": {"invalid": "a"*64}},
    {"untrusted_key": "ignored"},
])
def test_closed_manifest(changes: dict) -> None:
    with pytest.raises(ValueError):
        encode_manifest(json.loads(RAW) | changes)


def test_successor_can_select_an_empty_set() -> None:
    manifest = json.loads(RAW) | {"generation": 2, "parent_digest": VECTOR["manifest_sha256"], "objects": {}}
    raw, signature = sign_manifest(manifest, TEST_SIGNER)
    assert verify_manifest(raw, signature, KEY) == manifest
