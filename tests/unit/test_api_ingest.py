from __future__ import annotations

import json

from azazel_knowledge.api import limits
from _api_support import add_api_client, auth_header, make_client


def test_events_accepted_returns_batch_id(tmp_path):
    client, settings, local_db_path, _ = make_client(tmp_path)
    token = add_api_client(local_db_path, "edge1", ["ingest"])
    line = json.dumps({"event_id": "e1", "edge_id": "edge-1", "kind": "dns", "observed_at": "2026-07-06T11:00:00Z"})
    resp = client.post("/v1/events", content=(line + "\n").encode(), headers=auth_header(token))
    assert resp.status_code == 202
    batch_id = resp.json()["batch_id"]
    assert batch_id


def test_malformed_line_still_accepted_202(tmp_path):
    client, settings, local_db_path, _ = make_client(tmp_path)
    token = add_api_client(local_db_path, "edge1", ["ingest"])
    resp = client.post("/v1/events", content=b"not json at all\n", headers=auth_header(token))
    assert resp.status_code == 202


def test_flows_and_reactions_accepted(tmp_path):
    client, settings, local_db_path, _ = make_client(tmp_path)
    token = add_api_client(local_db_path, "edge1", ["ingest"])
    resp = client.post("/v1/flows", content=b'{"a": 1}\n', headers=auth_header(token))
    assert resp.status_code == 202
    resp = client.post("/v1/reactions", content=b'{"a": 1}\n', headers=auth_header(token))
    assert resp.status_code == 202


def test_batch_status_pending_before_drain(tmp_path):
    client, settings, local_db_path, _ = make_client(tmp_path)
    token = add_api_client(local_db_path, "edge1", ["ingest"])
    resp = client.post("/v1/events", content=b'{"a": 1}\n', headers=auth_header(token))
    batch_id = resp.json()["batch_id"]
    status = client.get(f"/v1/ingest/{batch_id}", headers=auth_header(token))
    assert status.status_code == 200
    assert status.json()["drained"] is False


def test_batch_status_unknown_is_404(tmp_path):
    client, settings, local_db_path, _ = make_client(tmp_path)
    token = add_api_client(local_db_path, "edge1", ["ingest"])
    resp = client.get("/v1/ingest/does-not-exist", headers=auth_header(token))
    assert resp.status_code == 404


def test_batch_status_reflects_drained_status_file(tmp_path):
    client, settings, local_db_path, _ = make_client(tmp_path)
    token = add_api_client(local_db_path, "edge1", ["ingest"])
    resp = client.post("/v1/events", content=b'{"a": 1}\n', headers=auth_header(token))
    batch_id = resp.json()["batch_id"]

    from azazel_knowledge.ingest.spool import BatchStatus, SpoolWriter

    spool = SpoolWriter(settings.spool_root)
    spool.write_status(
        "events",
        batch_id,
        BatchStatus(batch_id=batch_id, accepted="2026-07-06T12:00:00Z", line_count=1, valid=1, invalid=[], drained=True),
    )
    status = client.get(f"/v1/ingest/{batch_id}", headers=auth_header(token))
    assert status.status_code == 200
    body = status.json()
    assert body["drained"] is True
    assert body["valid"] == 1


def test_ingest_quota_exceeded_returns_503(tmp_path):
    data_db_dir = tmp_path / "data" / "db"
    local_db_path = tmp_path / "data" / "local.db"
    from _api_support import make_intel_generation, make_local_db
    from azazel_knowledge.api.app import Settings, create_app
    from azazel_knowledge.core.clock import FixedClock
    from _api_support import CONFIG_DIR, QUERY_AS_OF
    from fastapi.testclient import TestClient

    make_local_db(local_db_path)
    make_intel_generation(data_db_dir, 1)
    settings = Settings(
        config_dir=CONFIG_DIR,
        local_db_path=local_db_path,
        data_db_dir=data_db_dir,
        spool_root=tmp_path / "var" / "ingest",
        audit_dir=tmp_path / "var" / "audit" / "api",
        clock=FixedClock(QUERY_AS_OF),
        ingest_quota_bytes=64,
    )
    client = TestClient(create_app(settings))
    token = add_api_client(local_db_path, "edge1", ["ingest"])

    big_line = "x" * 128
    resp = client.post("/v1/events", content=(big_line + "\n").encode(), headers=auth_header(token))
    assert resp.status_code == 503
    assert resp.json()["detail"]["error"] == "ingest_quota_exceeded"
    assert "Retry-After" in resp.headers


def test_ingest_batch_too_large_returns_413(tmp_path):
    client, settings, local_db_path, _ = make_client(tmp_path)
    token = add_api_client(local_db_path, "edge1", ["ingest"])
    oversized = ("x" * (limits.INGEST_BATCH_MAX_BYTES + 10)).encode()
    resp = client.post("/v1/events", content=oversized, headers=auth_header(token))
    assert resp.status_code == 413


def test_reaction_backlog_preserves_validation_and_deduplicates_delivery(tmp_path):
    from contextlib import closing
    import sqlite3

    from azazel_knowledge.db.writer import PrioritySingleWriterQueue
    from azazel_knowledge.ingest.drain import drain_endpoint

    client, settings, db, _ = make_client(tmp_path)
    headers = auth_header(add_api_client(db, "edge1", ["ingest"]))
    fact = {
        "edge_id": "edge1", "actor_key": "synthetic-session",
        "action_applied": "redirect", "applied_at": "2026-07-06T11:00:00Z",
        "reaction": "unknown", "reaction_window_s": 30, "evidence_refs": ["ev-1"],
    }
    batches = []
    for record in (fact, {"invalid": True}, fact):
        response = client.post("/v1/reactions", content=json.dumps(record) + "\n", headers=headers)
        assert response.status_code == 202
        batches.append(response.json()["batch_id"])

    def batch_status(batch):
        response = client.get(f"/v1/ingest/{batch}", headers=headers)
        assert response.status_code == 200
        return response.json()

    assert all(not batch_status(batch)["drained"] for batch in batches)
    writer = PrioritySingleWriterQueue(db, tmp_path / "writer.lock")
    writer.open()
    try:
        drain_endpoint("reactions", client.app.state.spool, writer, clock=settings.clock)
    finally:
        writer.close()

    statuses = [batch_status(batch) for batch in batches]
    assert all(status["drained"] for status in statuses)
    assert [status["valid"] for status in statuses] == [1, 0, 1]
    with closing(sqlite3.connect(db)) as reader:
        assert reader.execute("SELECT reaction, trust_tier FROM reaction").fetchall() == [
            ("unknown", "provisional")
        ]
