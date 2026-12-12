"""Bounded synthetic evaluation of reviewed memory. No operational entry point."""

import fcntl
import hashlib
import json
import re
import uuid
from datetime import datetime

from .index import IndexUnavailable, search_candidates
from .repository import Repository, _directory
from .review import ReviewStore, local_level
from .schema import BODY_SECTIONS, applicable, parse_card


def compile_observation(origin: dict, scope: dict, ref: dict, created_at: str) -> bytes:
    """Deterministically project one observation. Never copy event text or infer execution."""
    identity = [origin["node_id"], origin["deployment_epoch"], ref["evidence_id"],
                ref["content_digest"], "v1", "episodic"]
    identifier = uuid.uuid5(uuid.NAMESPACE_OID, json.dumps(identity, separators=(",", ":")))
    card = dict(schema="azazel.operational-memory/v1", memory_id=str(identifier), revision=1,
                previous_digest=None, memory_type="episodic", title="Observation", status="candidate",
                validation_level=0, origin=origin, scope=scope, export_policy="review",
                classification="synthetic", related_memories=[],
                provenance=dict(generator="synthetic-observer", generator_version="v1",
                                config_digest=hashlib.sha256(b"synthetic-observer/v1").hexdigest(),
                                evidence_refs=[ref]),
                applicability=dict(required_conditions=[], exclusion_conditions=[]),
                assessment=dict(evidence_quality="unknown", causal_strength="unknown", observation_count=1,
                                contradiction_count=0, outcome="unknown"),
                validity=dict(created_at=created_at, reviewed_at=None, review_after=None, expires_at=None))
    body = "".join(f"## {section}\nUnknown\n" for section in BODY_SECTIONS)
    raw = ("---\n" + json.dumps(card, sort_keys=True) + "\n---\n" + body).encode()
    parse_card(raw)
    return raw


def suppression(before: int, after: int, *, execution: str, comparable: bool, complete: bool) -> float | None:
    """Percentage change of comparable counts, without attribution."""
    if (execution != "executed" or comparable is not True or complete is not True
            or type(before) is not int or type(after) is not int or before <= 0 or after < 0):
        return None
    return 100 * (before - after) / before


def retrieve(repo: Repository, review: ReviewStore, term: str, *, context: dict, mission: str,
             as_of: datetime, authorized: bool, minimum_level: int = 2) -> dict:
    """Small-corpus reference oracle; evaluates contradictions independent of text match."""
    if authorized is not True or not mission or as_of.tzinfo is None or not 0 < len(term) <= 256:
        raise ValueError("invalid trusted query context")
    if type(minimum_level) is not int or minimum_level not in (1, 2, 3):
        raise ValueError("invalid minimum validation level")
    candidates = search_candidates(repo, term, environment_id=context.get("environment_id"),
                                   service_class=context.get("service_class"))
    matched = {identifier for identifier, _, _ in candidates.references}
    with review.transaction() as db, _directory(repo.root) as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        manifest, head = repo._head()
        if manifest != candidates.manifest_digest:
            raise IndexUnavailable("generation changed during review")
        if len(head["objects"]) > 100:
            raise ValueError("pilot corpus limit")
        hits, opposed, contradictions = [], set(), {}
        visible_matches = set()
        for identifier, digest in head["objects"].items():
            _, card = repo._card(head, identifier)
            if (card["origin"]["mission_id"] != mission or card["classification"] != "synthetic"
                    or any(card["scope"][k] != context.get(k) for k in ("environment_id", "service_class"))
                    or not applicable(card, context)):
                continue
            level = local_level(db, card, digest)
            validity = card["validity"]
            created = datetime.fromisoformat(validity["created_at"])
            if (not level or as_of < created or any(validity[k] and as_of >= datetime.fromisoformat(validity[k])
                    for k in ("review_after", "expires_at"))):
                continue
            if identifier in matched:
                visible_matches.add(identifier)
            for link in card["related_memories"]:
                if link["relation"] == "contradicts":
                    opposed.update((identifier, link["memory_id"]))
                    reference = (identifier, card["revision"], digest)
                    contradictions.setdefault(reference, set()).update((identifier, link["memory_id"]))
            if card["assessment"]["contradiction_count"]:
                opposed.add(identifier)
            title = term in card["title"]
            if identifier not in matched or level < minimum_level:
                continue
            # R title/body=100/50; E exact scope; Q local level; F within 30 days;
            # H independent corroboration established at level 2+. Integer score.
            score = (35 * (100 if title else 50) + 2500 + 20 * (level * 100 // 3)
                     + 1000 * ((as_of-created).days < 30) + 1000 * (level >= 2)) // 100
            hits.append((score, identifier, card["revision"], digest))
        eligible = sorted((hit for hit in hits if hit[1] not in opposed), key=lambda h: (-h[0], h[1]))
        counter = sorted(ref for ref, ids in contradictions.items() if ids & visible_matches)
        return dict(manifest=manifest, generation=head["generation"], results=eligible[:5],
                    truncated=len(eligible) > 5, counterevidence=counter[:3],
                    counterevidence_truncated=len(counter) > 3, advisory_only=True)


def effectiveness(*, incident: str, action: str, execution: str, evidence_digest: str,
                  before: dict, after: dict, alternatives: tuple[str, ...]) -> dict:
    """Summarize aggregate measurements in equal-duration, nonoverlapping UTC windows."""
    if execution not in {"executed", "would", "failed", "unknown"} or not re.fullmatch("[a-f0-9]{64}", evidence_digest):
        raise ValueError("invalid outcome reference")
    intervals = []
    for window in (before, after):
        start, end = (datetime.fromisoformat(window[key]) for key in ("start", "end"))
        if start.utcoffset() is None or end.utcoffset() is None or end <= start:
            raise ValueError("invalid measurement window")
        intervals.append((start, end))
    (a, b), (c, d) = intervals
    comparable = (b <= c and b-a == d-c and before["unit"] == after["unit"]
                  and before["metric"] == after["metric"] and before["samples"] == after["samples"])
    complete = all(w["coverage"] == "complete" and type(w["samples"]) is int and w["samples"] > 0
                   and w["missing"] == 0 and w["service_health"] == "healthy" for w in (before, after))
    percent = suppression(before["count"], after["count"], execution=execution, comparable=comparable, complete=complete)
    return dict(incident=incident, action=action, execution=execution, evidence_digest=evidence_digest,
                before=dict(before), after=dict(after), alternatives=alternatives, suppression_pct=percent,
                causal_strength="unknown", outcome="unknown" if percent is None else "observed-change")
