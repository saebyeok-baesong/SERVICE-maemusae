import itertools
import json

from sqlalchemy import select

from app.audit.models import (
    AuditChainHead,
    AuditLog,
    IncidentHistory,
    IncidentInfo,
    IncidentResource,
    IncidentSummary,
)
from app.audit.service import _chain_hash
from app.core.config import settings


def test_a01_bruteforce_records_v3_audit_chain_and_incident(client, db, make_user):
    victim = make_user("victim01")

    for _ in range(settings.login_lock_max_attempts - 1):
        res = client.post("/api/auth/login", json={"user_id": "victim01", "password": "bad-pass"})
        assert res.status_code == 401
    locked = client.post("/api/auth/login", json={"user_id": "victim01", "password": "bad-pass"})
    assert locked.status_code == 429

    logs = db.execute(select(AuditLog).order_by(AuditLog.seq)).scalars().all()
    assert len(logs) == settings.login_lock_max_attempts + 1

    dumped = json.dumps([r.payload for r in logs], ensure_ascii=False)
    assert "victim01" not in dumped
    assert "bad-pass" not in dumped

    assert logs[0].prev_hash == "0" * 64
    assert logs[0].hash == _chain_hash(logs[0].prev_hash, logs[0].payload)
    for prev, cur in itertools.pairwise(logs):
        assert cur.prev_hash == prev.hash
        assert cur.hash == _chain_hash(cur.prev_hash, cur.payload)

    head = db.get(AuditChainHead, 1)
    assert head is not None
    assert head.last_seq == logs[-1].seq
    assert head.last_hash == logs[-1].hash

    info = db.execute(select(IncidentInfo).where(IncidentInfo.rule_id == "A-01")).scalar_one()
    assert info.severity == "P4"
    assert info.block_scope == "ACCOUNT"
    assert info.response_level == "L4"
    assert info.detection_event_id == logs[-2].event_id
    assert logs[-1].event_name == "incident.opened"
    assert logs[-1].incident_id == info.incident_id

    summary = db.get(IncidentSummary, info.incident_id)
    assert summary is not None
    assert summary.status == "detected"
    assert summary.data_exposure == "unknown"
    assert summary.auto_fields == ["status", "auto_action_summary"]

    history = db.execute(
        select(IncidentHistory).where(IncidentHistory.incident_id == info.incident_id)
    ).scalar_one()
    assert history.filter_group == "system"
    assert history.entry_type == "detection"
    assert history.audit_event_id == logs[-2].event_id

    resource = db.execute(
        select(IncidentResource).where(IncidentResource.incident_id == info.incident_id)
    ).scalar_one()
    assert resource.resource_type == "user"
    assert resource.resource_id == victim.id
    assert resource.role == "affected"
