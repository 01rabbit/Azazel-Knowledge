from datetime import datetime

import gzip
import hashlib
import json

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey

from azazel_knowledge.operational_memory.vault_edit import capture_proposal, proposed_revision, write_vault
from azazel_knowledge.operational_memory.exchange import export_derivative, pack, quarantine, unpack
from azazel_knowledge.operational_memory.index import rebuild_index
from azazel_knowledge.operational_memory.pilot import compile_observation, effectiveness, retrieve, suppression
from azazel_knowledge.operational_memory.repository import Repository
from azazel_knowledge.operational_memory.review import ReviewStore
from azazel_knowledge.operational_memory.schema import parse_card
from azazel_knowledge.operational_memory.signatures import sign_card, sign_manifest

ORIGIN = dict(node_id="fixture", deployment_epoch="pilot", mission_id="example")
SCOPE = dict(environment_id="lab", service_class="notes", transferability="local")
REF = dict(content_digest="a"*64, source="fixture", availability="available", evidence_id="synthetic-only")
STAMP = "2026-01-01T00:00:00Z"
NOW = datetime.fromisoformat(STAMP)


@pytest.fixture
def pilot(tmp_path):
    review = ReviewStore(tmp_path / "review.db")
    review.initialize()
    raw = compile_observation(ORIGIN, SCOPE, REF, STAMP)
    digest = review.register(raw)
    review.decide(raw, expected="candidate", target="quarantined", actor="operator")
    return review, raw, digest


def approve(review, raw):
    review.observe("fixture", "pilot", REF, "v1", "episodic")
    review.decide(raw, expected="quarantined", target="verified", level=3, actor="operator",
                  corroborated=True, negative_tests_passed=True, repeated_independent=True)


def test_evidence_lifecycle(pilot):
    review, raw, _ = pilot
    assert raw == compile_observation(ORIGIN, SCOPE, REF, STAMP)
    with pytest.raises(ValueError, match="insufficient"):
        review.decide(raw, expected="quarantined", target="verified", level=1, actor="operator")
    assert review.ingest(raw) == "recorded"
    assert review.ingest(raw) == "duplicate"
    with review.transaction() as db:
        assert db.execute("SELECT raw FROM drafts").fetchall() == [(raw,)]
    approve(review, raw)
    assert review.observe("fixture", "pilot", REF, "v1", "episodic") == "duplicate"
    assert review.observe("fixture", "pilot", REF | {"content_digest": "b"*64}, "v1", "episodic") == "conflict"
    assert review.observe("fixture", "pilot", REF, "v1", "episodic") == "conflict"
    review.decide(raw, expected="verified", target="revoked", actor="operator")
    with pytest.raises(ValueError):
        approve(review, raw)


def signed_repository(tmp_path, raw, digest):
    cards, commits = SigningKey.generate(), SigningKey.generate()
    repo = Repository(tmp_path/"repo", cards.verify_key, commits.verify_key)
    repo.initialize()
    identifier = parse_card(raw)[0]["memory_id"]
    manifest = dict(schema="azazel.operational-memory-manifest/v1", generation=1, parent_digest=None,
                    approval_digest="b"*64, policy_digest="c"*64, objects={identifier: digest})
    repo.commit(raw, sign_card(raw, cards), *sign_manifest(manifest, commits))
    rebuild_index(repo)
    return repo, identifier, cards, commits


def test_reviewed_retrieval(tmp_path, pilot):
    review, raw, digest = pilot
    approve(review, raw)
    repo, identifier, cards, commits = signed_repository(tmp_path, raw, digest)
    args = dict(context=SCOPE, mission="example", as_of=NOW, authorized=True)
    assert retrieve(repo, review, "Observation", **args)["results"] == [(100, identifier, 1, digest)]
    assert retrieve(repo, review, "Unknown", **args)["results"][0][0] == 82
    assert not retrieve(repo, review, "Observation", **(args | {"mission":"elsewhere"}))["results"]
    # Independent search: the contradicting card does not contain the query term.
    other_ref = REF | {"evidence_id": "counter", "content_digest": "b"*64}
    counter, body = parse_card(compile_observation(ORIGIN, SCOPE, other_ref, STAMP))
    counter.update(title="Counter", related_memories=[dict(memory_id=identifier, relation="contradicts")])
    counter_raw = ("---\n" + json.dumps(counter) + "\n---\n" + body).encode()
    counter_digest = review.register(counter_raw)
    review.observe("fixture", "pilot", other_ref, "v1", "episodic")
    review.decide(counter_raw, expected="candidate", target="quarantined", actor="operator")
    review.decide(counter_raw, expected="quarantined", target="verified", level=1, actor="operator")
    parent, first = repo._head()
    second = first | {"generation": 2, "parent_digest": parent,
                      "objects": first["objects"] | {counter["memory_id"]: counter_digest}}
    repo.commit(counter_raw, sign_card(counter_raw, cards), *sign_manifest(second, commits))
    rebuild_index(repo)
    assert not retrieve(repo, review, "Observation", **args)["results"]
    review.decide(counter_raw, expected="verified", target="revoked", actor="operator")
    assert retrieve(repo, review, "Observation", **args)["results"]
    review.register(raw + b"conflicting revision")
    assert not retrieve(repo, review, "Observation", **args)["results"]


def test_offline_transfer(tmp_path, pilot):
    review, raw, digest = pilot
    repo, identifier, cards, commits = signed_repository(tmp_path, raw, digest)
    signer = SigningKey.generate()
    args = dict(destination="lab", grants={(digest,"synthetic","lab")}, alias_key=b"z"*32, signer=signer, as_of=NOW)
    with pytest.raises(ValueError, match="denied"):
        export_derivative(repo, identifier, review, **args)
    approve(review, raw)
    with pytest.raises(ValueError, match="denied"):
        export_derivative(repo, identifier, review, **(args | {"destination":"other"}))
    data, sig = export_derivative(repo, identifier, review, **args)
    assert b"synthetic-only" not in data and b"fixture" not in data
    local = dict(destination="lab", accepted={("lab", hashlib.sha256(data).hexdigest())})
    with pytest.raises(ValueError):
        write_vault(tmp_path, data, sig, signer.verify_key, destination="lab", accepted=set())
    vault = write_vault(tmp_path, data, sig, signer.verify_key, **local)
    assert "[[Observation]]" in (vault/"Index.md").read_text()
    note = vault / "Observation.md"
    edited = note.read_bytes() + b"Human correction"
    note.write_bytes(edited)
    proposal = capture_proposal(review, data, sig, signer.verify_key, edited)
    assert capture_proposal(review, data, sig, signer.verify_key, edited) == proposal
    assert write_vault(tmp_path, data, sig, signer.verify_key, **local) == vault and note.read_bytes() == edited
    revised = proposed_revision(repo, identifier, review, proposal, data, sig, signer.verify_key, args["alias_key"])
    assert parse_card(revised)[0]["status"] == "candidate"
    assert parse_card(revised)[0]["previous_digest"] == digest
    assert repo.current_card(identifier) == raw
    archive = pack(data, sig)
    for invalid in (archive + archive, gzip.compress(b"x"*11000),
                    gzip.compress(b"../" + gzip.decompress(archive)[3:])):
        with pytest.raises(ValueError):
            unpack(invalid, signer.verify_key, review, destination="lab")
    assert unpack(archive, signer.verify_key, review, destination="lab") == "quarantined"
    assert quarantine(data, sig, signer.verify_key, review, destination="lab") == "duplicate"
    with pytest.raises(BadSignatureError):
        quarantine(data + b" ", sig, signer.verify_key, review, destination="lab")
    with pytest.raises(ValueError):
        quarantine(data, sig, signer.verify_key, review, destination="other")
    review.decide(raw, expected="verified", target="revoked", actor="operator")
    with pytest.raises(ValueError):
        export_derivative(repo, identifier, review, **args)

    review.decide(revised, expected="candidate", target="quarantined", actor="operator")
    approve(review, revised)
    revised_digest = hashlib.sha256(revised).hexdigest()
    previous, manifest = repo._head()
    manifest = manifest | {"generation": 2, "parent_digest": previous, "objects": {identifier: revised_digest}}
    repo.commit(revised, sign_card(revised, cards), *sign_manifest(manifest, commits))
    with pytest.raises(ValueError):
        export_derivative(repo, identifier, review, **args)
    new_args = args | {"grants": {(revised_digest, "synthetic", "lab")}}
    second, second_sig = export_derivative(repo, identifier, review, **new_args)
    assert unpack(pack(second, second_sig), signer.verify_key, review, destination="lab") == "quarantined"
    with pytest.raises(ValueError):
        write_vault(tmp_path, second, second_sig, signer.verify_key, **local)
    accepted = {("lab", hashlib.sha256(second).hexdigest())}
    updated = write_vault(tmp_path, second, second_sig, signer.verify_key, destination="lab", accepted=accepted)
    assert b"revision 2" in (updated/"Observation.md").read_bytes()
    with pytest.raises(ValueError, match="stale"):
        proposed_revision(repo, identifier, review, proposal, data, sig, signer.verify_key, args["alias_key"])


def test_effectiveness_requires_observed_execution():
    args = dict(execution="executed", comparable=True, complete=True)
    assert suppression(10, 3, **args) == 70
    for override in ({"execution":"would"}, {"complete":False}, {"comparable":False}):
        assert suppression(10, 3, **(args | override)) is None
    assert suppression(0, 1, **args) is None
    first = dict(start=STAMP, end="2026-01-01T00:01:00Z", unit="events", metric="errors", count=10,
                 samples=60, missing=0, coverage="complete", service_health="healthy")
    following = first | {"start": first["end"], "end":"2026-01-01T00:02:00Z", "count":3}
    params = dict(incident="demo", action="observe", execution="executed", evidence_digest="a"*64,
                  before=first, after=following, alternatives=("voluntary stop",))
    record = effectiveness(**params)
    assert record["suppression_pct"] == 70 and record["causal_strength"] == "unknown"
    assert effectiveness(**(params | {"after": following | {"missing":1}}))["outcome"] == "unknown"


def test_retention_tombstone_survives_restart(pilot):
    review, raw, _ = pilot
    approve(review, raw)
    review.observe("fixture", "pilot", REF | {"availability":"expired"}, "v1", "episodic")
    reopened = ReviewStore(review.path)
    assert reopened.observe("fixture", "pilot", REF, "v1", "episodic") == "expired"
    assert reopened.observe("fixture", "new-epoch", REF, "v1", "episodic") == "recorded"
    from azazel_knowledge.operational_memory.review import evidence_current
    with reopened.transaction() as db:
        assert not evidence_current(db, parse_card(raw)[0])
