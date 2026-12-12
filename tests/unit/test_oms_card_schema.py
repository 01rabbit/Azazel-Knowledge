import json

import pytest

from azazel_knowledge.operational_memory.schema import applicable, parse_card


HEADER = '''{
  "schema": "azazel.operational-memory/v1",
  "memory_id": "99999999-9999-4999-8999-999999999999",
  "revision": 1,
  "previous_digest": null,
  "memory_type": "reflective",
  "title": "点検メモ",
  "status": "verified",
  "validation_level": 3,
  "origin": {
    "node_id": "sample-node",
    "deployment_epoch": "sample-epoch",
    "mission_id": "sample-mission"
  },
  "provenance": {
    "generator": "fixture",
    "generator_version": "v1",
    "config_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "evidence_refs": []
  },
  "scope": {
    "environment_id": "lab",
    "service_class": "notes",
    "transferability": "local"
  },
  "applicability": {
    "required_conditions": [
      {
        "field": "environment_id",
        "equals": "lab"
      }
    ],
    "exclusion_conditions": []
  },
  "assessment": {
    "evidence_quality": "unknown",
    "causal_strength": "unknown",
    "observation_count": 0,
    "contradiction_count": 0,
    "outcome": "unknown"
  },
  "validity": {
    "created_at": "2026-01-01T00:00:00Z",
    "reviewed_at": null,
    "review_after": null,
    "expires_at": null
  },
  "classification": "synthetic",
  "export_policy": "review",
  "related_memories": []
}'''
BODY = '## Observed Facts\n記録なし\n## Operational Context\n記録なし\n## Interpretation\n記録なし\n## Action Observed\n記録なし\n## Outcome Evidence\n記録なし\n## Counterevidence\n記録なし\n## Applicability\n記録なし\n## Limitations\n記録なし\n## Lessons\n記録なし\n## Related Memory\n記録なし\n'
RAW = ('---\n' + HEADER + '\n---\n' + BODY).encode()

def test_deterministic_card_and_default_deny() -> None:
    fields = json.loads(HEADER)
    del fields["export_policy"]
    raw = ("---\n" + json.dumps(fields) + "\n---\n" + BODY).encode()
    card, body = parse_card(raw)
    assert parse_card(raw) == (card, body)
    assert card["export_policy"] == "deny"
    assert body == BODY
    assert applicable(card, {"environment_id": "lab"})
    assert not applicable(card, {})
    card["applicability"]["exclusion_conditions"] = [{"field": "service_class", "equals": "x"}]
    assert not applicable(card, {"environment_id": "lab"})
    assert not applicable(card, {"environment_id": "lab", "service_class": "x"})
    assert applicable(card, {"environment_id": "lab", "service_class": "y"})


@pytest.mark.parametrize("before,after", [
    (b'"revision": 1', b'"revision": "1"'), (b'"revision": 1', b'"revision": true'),
    (b'"revision": 1', b'"revision": 2'), (b'"revision": 1', b'"revision": 1, "revision": 1'),
    (b'"revision": 1', b'"revision": &a 1'), (b'"revision": 1', b'"revision": *a'),
    (b'"revision": 1', b'"revision": !!int 1'), (b'"revision": 1', b'"revision": [[[[[[[[1]]]]]]]]'),
    (b'2026-01-01T00:00:00Z', b'2026-02-31T00:00:00Z'), (b'null', b'false'),
    (b'"title"', b'"unknown"'), (b'"lab"', b'"\xff"'), (b'\n', b'\r\n'),
    (b'"evidence_refs": []', b'"evidence_refs": [' + b'{},'*64 + b'{}]'),
    (b'"related_memories": []', b'"related_memories": [' + b'{},'*32 + b'{}]'),
])
def test_invalid_card(before: bytes, after: bytes) -> None:
    assert before in RAW
    with pytest.raises(ValueError):
        parse_card(RAW.replace(before, after, 1))


def test_card_limits_and_parent_digest() -> None:
    header, body = RAW.split(b"\n---\n")
    exact = header + b"\n---\n" + body.ljust(49152, b"x")
    assert len(parse_card(exact)[1].encode()) == 49152
    with pytest.raises(ValueError):
        parse_card(exact + b"x")
    with pytest.raises(ValueError):
        parse_card(b"x" * 65537)
    later = RAW.replace(b'"revision": 1', b'"revision": 2').replace(b'null', b'"' + b'a'*64 + b'"', 1)
    assert parse_card(later)[0]["revision"] == 2
    with pytest.raises(ValueError):
        parse_card(RAW.replace(b"## Limitations", b"## Other"))
