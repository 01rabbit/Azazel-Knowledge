"""Isolated v1 card parser. Parsed status and provenance are untrusted input."""

import re
from datetime import datetime
from uuid import UUID

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode
from yaml.tokens import AliasToken, AnchorToken, DirectiveToken, TagToken


BODY_SECTIONS = (
    "Observed Facts", "Operational Context", "Interpretation", "Action Observed",
    "Outcome Evidence", "Counterevidence", "Applicability", "Limitations", "Lessons",
    "Related Memory",
)


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("invalid operational memory card")


def _mapping(value: object, fields: str) -> dict:
    _require(isinstance(value, dict) and set(value) == set(fields.split()))
    return value


def _text(value: object, limit: int = 256) -> None:
    _require(type(value) is str and 0 < len(value) <= limit and value.isprintable())


def _digest(value: object) -> None:
    _require(isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None)


def _uuid(value: object) -> None:
    _text(value, 36)
    _require(str(UUID(value)) == value)


def _items(value: object, limit: int) -> list:
    _require(isinstance(value, list) and len(value) <= limit)
    return value


def _decode(node: Node) -> object:
    if isinstance(node, MappingNode):
        result = {}
        for key, child in node.value:
            _require(isinstance(key, ScalarNode) and key.value not in result)
            result[key.value] = _decode(child)
        return result
    if isinstance(node, SequenceNode):
        return [_decode(child) for child in node.value]
    _require(isinstance(node, ScalarNode))
    if node.style is None:
        if node.value in ("true", "false"):
            return node.value == "true"
        if node.value == "null":
            return None
        if re.fullmatch(r"0|[1-9][0-9]{0,17}", node.value):
            return int(node.value)
    return node.value


def _timestamp(value: object) -> datetime:
    _text(value, 64)
    _require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.[0-9]+)?(?:Z|\+00:00)", value) is not None)
    return datetime.fromisoformat(value)


def parse_card(raw: bytes) -> tuple[dict, str]:
    """Validate a card without granting approval or executing its Markdown."""
    _require(len(raw) <= 65536 and raw.startswith(b"---\n") and b"\r" not in raw)
    header, separator, body = raw[4:].partition(b"\n---\n")
    _require(bool(separator) and len(body) <= 49152)
    body_text = body.decode("utf-8")
    headings = [line[3:] for line in body_text.split("\n") if line.startswith("## ")]
    _require(all(headings.count(section) == 1 for section in BODY_SECTIONS))
    source = header.decode("utf-8")
    try:
        for token in yaml.scan(source, Loader=yaml.BaseLoader):
            _require(not isinstance(token, (AliasToken, AnchorToken, TagToken, DirectiveToken)))
        depth = 0
        for event in yaml.parse(source, Loader=yaml.BaseLoader):
            if isinstance(event, yaml.events.CollectionStartEvent):
                depth += 1
                _require(depth <= 8)
            elif isinstance(event, yaml.events.CollectionEndEvent):
                depth -= 1
        root = yaml.compose(source, Loader=yaml.BaseLoader)
    except yaml.YAMLError as exc:
        raise ValueError("malformed card header") from exc
    decoded = _decode(root)
    if isinstance(decoded, dict):
        decoded.setdefault("export_policy", "deny")
    card = _mapping(decoded, "schema memory_id revision previous_digest memory_type title status validation_level origin provenance scope applicability assessment validity classification export_policy related_memories")
    _require(card["schema"] == "azazel.operational-memory/v1")
    _uuid(card["memory_id"])
    rev = card["revision"]
    _require(type(rev) is int and rev > 0)
    if rev == 1:
        _require(card["previous_digest"] is None)
    else:
        _digest(card["previous_digest"])
    _text(card["title"])
    _require(card["memory_type"] in ("episodic", "semantic", "procedural", "reflective", "environment"))
    _require(card["status"] in ("candidate", "quarantined", "verified", "rejected", "disputed", "stale", "superseded", "revoked"))
    _require(type(card["validation_level"]) is int and 0 <= card["validation_level"] <= 3)
    for value in _mapping(card["origin"], "node_id deployment_epoch mission_id").values():
        _text(value)
    provenance = _mapping(card["provenance"], "generator generator_version config_digest evidence_refs")
    _text(provenance["generator"])
    _text(provenance["generator_version"])
    _digest(provenance["config_digest"])
    for ref in _items(provenance["evidence_refs"], 64):
        _mapping(ref, "evidence_id content_digest source availability")
        _digest(ref["content_digest"])
        _text(ref["evidence_id"])
        _text(ref["source"])
        _require(ref["availability"] in ("available", "missing", "expired", "unknown"))
    scope = _mapping(card["scope"], "environment_id service_class transferability")
    for value in scope.values():
        _text(value)
    for conditions in _mapping(card["applicability"], "required_conditions exclusion_conditions").values():
        for predicate in _items(conditions, 32):
            _mapping(predicate, "field equals")
            _require(predicate["field"] in ("environment_id", "service_class"))
            _text(predicate["equals"])
    assessment = _mapping(card["assessment"], "evidence_quality causal_strength observation_count contradiction_count outcome")
    for key in ("observation_count", "contradiction_count"):
        _require(type(assessment[key]) is int and assessment[key] >= 0)
    for key in ("evidence_quality", "causal_strength", "outcome"):
        _text(assessment[key])
    validity = _mapping(card["validity"], "created_at reviewed_at review_after expires_at")
    created = _timestamp(validity["created_at"])
    for key in ("reviewed_at", "review_after", "expires_at"):
        if validity[key] is not None:
            _require(_timestamp(validity[key]) >= created)
    _text(card["classification"])
    _require(card["export_policy"] in ("deny", "review"))
    for link in _items(card["related_memories"], 32):
        _mapping(link, "memory_id relation")
        _uuid(link["memory_id"])
        _require(link["relation"] in ("related", "supersedes", "contradicts"))
    return card, body_text


def applicable(card: dict, context: dict[str, str]) -> bool:
    """Missing facts withhold both required and exclusion predicates."""
    predicates = card["applicability"]
    for group in ("required_conditions", "exclusion_conditions"):
        for predicate in predicates[group]:
            actual = context.get(predicate["field"])
            if not isinstance(actual, str) or not actual or (actual == predicate["equals"]) != (group == "required_conditions"):
                return False
    return True
