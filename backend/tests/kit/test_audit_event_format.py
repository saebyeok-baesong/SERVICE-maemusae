"""감사 이벤트가 SPEC 공통 이벤트 형식 1.0 을 지키는지 (#23). 스키마는 SPEC contracts/schemas 의 사본입니다."""

import itertools
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

from jsonschema import Draft202012Validator
from sqlalchemy import select

from app.audit.models import AuditChainHead, AuditLog
from app.audit.service import _chain_hash
from app.auth import service as auth_service
from app.core.common_event import build_event
from app.core.config import settings

VALIDATOR = Draft202012Validator(
    json.loads(Path(__file__).with_name("common-event-1.0.schema.json").read_text())
)
COOKIE = "meerkit_refresh"


def _login(client, login_id, password="password123"):
    return client.post("/api/auth/login", json={"user_id": login_id, "password": password})


def _payloads(db) -> list[dict]:
    return [r.payload for r in db.execute(select(AuditLog).order_by(AuditLog.seq)).scalars()]


def test_every_record_event_path_matches_schema(client, db, make_user, monkeypatch):
    make_user("user01")
    make_user("victim01")
    make_user("gone01").deactivated_at = datetime.now(UTC)
    make_user("off01").is_active = False
    db.flush()

    assert _login(client, "nobody").status_code == 401
    assert _login(client, "gone01").status_code == 401
    assert _login(client, "off01").status_code == 401
    for _ in range(settings.login_lock_max_attempts - 1):
        assert _login(client, "victim01", "bad-pass").status_code == 401
    assert _login(client, "victim01", "bad-pass").status_code == 429
    assert _login(client, "victim01").status_code == 429

    first = _login(client, "user01").cookies[COOKIE]
    client.cookies.set(COOKIE, first, path="/api/auth")
    assert client.post("/api/auth/refresh").status_code == 200
    monkeypatch.setattr(auth_service, "REFRESH_REUSE_GRACE_SECONDS", -1)
    client.cookies.clear()
    client.cookies.set(COOKIE, first, path="/api/auth")
    assert client.post("/api/auth/refresh").status_code == 401

    payloads = _payloads(db)
    for p in payloads:
        assert [e.message for e in VALIDATOR.iter_errors(p)] == [], p["event_name"]
        assert p["service"] == "maemusae-api"

    paths = {(p["event_name"], p["error"]["code"], p["security"]["rule_id"]) for p in payloads}
    assert paths == {
        ("auth.login_failed", "INVALID_CREDENTIALS", None),
        ("auth.login_failed", "WITHDRAWN_USER", None),
        ("auth.login_failed", "INACTIVE_USER", None),
        ("auth.login_failed", "ACCOUNT_LOCKED", "A-01"),
        ("auth.login_succeeded", None, None),
        ("auth.refresh_reused", None, "A-03"),
        ("incident.opened", None, "A-01"),
        ("incident.opened", None, "A-03"),
    }

    locks = [p["security"] for p in payloads if p["error"]["code"] == "ACCOUNT_LOCKED"]
    threshold = settings.login_lock_max_attempts
    assert [(s["failed_count"], s["lock_threshold"]) for s in locks] == [(threshold, threshold), (None, None)]
    counts = [
        p["security"]["failed_count"]
        for p in payloads
        if p["error"]["code"] == "INVALID_CREDENTIALS"
    ]
    assert counts == [None, *range(1, threshold)]
    [reused] = [p for p in payloads if p["event_name"] == "auth.refresh_reused"]
    assert reused["security"]["revoked_count"] == 1
    assert reused["actor"]["ref"].startswith("usr_v1_")


def test_dev_environment_is_sent_as_development(monkeypatch):
    monkeypatch.setattr(settings, "app_env", "dev")
    event = build_event(
        event_id=str(uuid.uuid4()),
        timestamp=datetime.now(UTC),
        event_name="auth.login_succeeded",
        category="security",
        level="INFO",
        outcome="success",
        request_id=None,
    )
    assert event["environment"] == "development"
    assert list(VALIDATOR.iter_errors(event)) == []


def test_hash_chain_continues_from_rows_in_the_old_shape(client, db, make_user):
    make_user("victim01")
    head = db.get(AuditChainHead, 1)
    old_payload = {
        "schema_version": "1.0",
        "event_id": str(uuid.uuid4()),
        "service": "watchnyang-api",
        "event_name": "auth.login_failed",
        "actor": None,
        "meta": {"failed_count": 1},
    }
    old_hash = _chain_hash(head.last_hash, old_payload)
    db.add(
        AuditLog(
            occurred_at=datetime.now(UTC),
            seq=head.last_seq + 1,
            event_id=uuid.UUID(old_payload["event_id"]),
            event_name="auth.login_failed",
            category="security",
            level="WARN",
            outcome="failure",
            payload=old_payload,
            prev_hash=head.last_hash,
            hash=old_hash,
        )
    )
    head.last_seq += 1
    head.last_hash = old_hash
    db.flush()

    assert _login(client, "victim01", "bad-pass").status_code == 401

    rows = db.execute(select(AuditLog).order_by(AuditLog.seq)).scalars().all()
    assert [r.payload.get("meta") is not None for r in rows] == [True, False]
    for prev, cur in itertools.pairwise(rows):
        assert cur.prev_hash == prev.hash
        assert cur.hash == _chain_hash(cur.prev_hash, cur.payload)
