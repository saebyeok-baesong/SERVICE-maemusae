"""와치냥 통합 API 로 보내기 (#28): 감사 이벤트, 처리하지 못한 예외, 1분 요약. 보내기가 실패해도 사용자 요청은 그대로."""

import itertools
import json
import logging
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from sqlalchemy import select

from app.audit.models import AuditLog
from app.core import ingest
from app.main import create_app

VALIDATOR = Draft202012Validator(
    json.loads(Path(__file__).with_name("common-event-1.0.schema.json").read_text())
)


class FakeOps:
    """통합 API 대신 받은 요청을 모읍니다. down 이면 연결 오류를 냅니다."""

    def __init__(self):
        self.down = False
        self.received: list[tuple[str, str, dict]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.received.append((request.url.path, request.headers["authorization"], json.loads(request.content)))
        if self.down:
            raise httpx.ConnectError("down", request=request)
        return httpx.Response(202, json={})

    def events(self) -> list[dict]:
        return [i["event"] for path, _, body in self.received if path == "/api/v1/events" for i in body["events"]]

    def summaries(self) -> list[dict]:
        return [body for path, _, body in self.received if path == "/api/v1/ingest/http-summary"]


@pytest.fixture
def ops(monkeypatch):
    fake = FakeOps()
    sender = ingest.Sender("http://ops.test", "test-token", window_sec=1, transport=httpx.MockTransport(fake))
    monkeypatch.setattr(ingest, "sender", sender)
    yield fake
    sender.stop()


@pytest.fixture
def app_logs():
    logger = logging.getLogger("app")
    logger.propagate = True
    yield
    logger.propagate = False


def _wait_for(check, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not check():
        assert time.monotonic() < deadline
        time.sleep(0.05)


def test_audit_events_are_sent_as_stored(ops, client, db, make_user):
    make_user("user01")
    assert client.post("/api/auth/login", json={"user_id": "user01", "password": "bad-pass"}).status_code == 401
    assert client.post("/api/auth/login", json={"user_id": "user01", "password": "password123"}).status_code == 200

    _wait_for(lambda: len(ops.events()) == 2)
    stored = [r.payload for r in db.execute(select(AuditLog).order_by(AuditLog.seq)).scalars()]
    assert ops.events() == stored
    assert {auth for _, auth, _ in ops.received} == {"Bearer test-token"}


def test_audit_event_in_an_outer_transaction_is_sent_only_after_commit(ops, client, db, make_user):
    from app.audit import service as audit_service

    user = make_user("user01")
    audit_service.record_event(db, event_name="auth.login_failed", actor_user_id=user.id, commit=False)
    db.rollback()
    kept = audit_service.record_event(db, event_name="auth.login_succeeded", actor_user_id=user.id, commit=False)
    time.sleep(1.5)
    assert ops.events() == []

    db.commit()
    _wait_for(lambda: len(ops.events()) == 1)
    assert ops.events() == [kept.payload]


def test_unhandled_exception_event_and_http_summary(ops, monkeypatch):
    monkeypatch.setenv("HOSTNAME", "api-7c9d4b-x2k8q")
    app = create_app()
    router = APIRouter()

    @router.get("/boom")
    def boom():
        raise KeyError("내부 비밀 메시지")

    app.include_router(router, prefix="/test")
    with TestClient(app, raise_server_exceptions=False) as client:
        for path in ("/health", "/health/ready", "/metrics"):
            assert client.get(path).status_code == 200
        boom_response = client.get("/test/boom")
        assert boom_response.status_code == 500
        assert client.get("/api/nope").status_code == 404
        _wait_for(lambda: sum(s["requests"] for s in ops.summaries()) >= 2)

    [event] = ops.events()
    assert list(VALIDATOR.iter_errors(event)) == []
    assert event["event_name"] == "app.exception.unhandled"
    assert event["service"] == "maemusae-api"
    assert event["error"]["code"] == "KEY_ERROR"
    assert event["request_id"] == boom_response.headers["x-request-id"]
    assert event["infra"]["target"] == {
        "cluster": None,
        "namespace": "maemusae",
        "app": "api",
        "container": "api",
        "pod": "api-7c9d4b-x2k8q",
    }
    assert "비밀" not in json.dumps(event, ensure_ascii=False)

    summaries = ops.summaries()
    assert sum(s["requests"] for s in summaries) == 2
    assert sum(s["server_errors"] for s in summaries) == 1
    assert {(s["service"], s["window_sec"]) for s in summaries} == {("maemusae-api", 1)}


def test_summary_is_sent_every_window_without_traffic(ops):
    ingest.sender.start()
    _wait_for(lambda: len(ops.summaries()) >= 2)
    ingest.sender.stop()

    summaries = ops.summaries()
    assert [(s["requests"], s["server_errors"]) for s in summaries] == [(0, 0)] * len(summaries)
    ends = [datetime.fromisoformat(s["window_end"]) for s in summaries]
    assert all(s["window_end"].endswith(".000Z") for s in summaries)
    assert [b - a for a, b in itertools.pairwise(ends)] == [timedelta(seconds=1)] * (len(ends) - 1)


def test_ops_down_keeps_login_working_and_logs_one_warning(ops, client, make_user, app_logs, caplog):
    ops.down = True
    make_user("user01")
    with caplog.at_level(logging.WARNING, logger="app.core.ingest"):
        assert client.post("/api/auth/login", json={"user_id": "user01", "password": "password123"}).status_code == 200
        _wait_for(lambda: len(ops.events()) == 1)
        ingest.sender.stop()

    assert len(ops.events()) == 1
    warnings = [r.getMessage() for r in caplog.records if "/api/v1/events" in r.getMessage()]
    assert warnings == ["통합 API 전송 실패 /api/v1/events ConnectError"]


def test_full_queue_drops_new_events(app_logs, caplog):
    entered, release = threading.Event(), threading.Event()
    batches = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/events":
            batches.append([i["event"]["n"] for i in json.loads(request.content)["events"]])
            entered.set()
            release.wait(5)
        return httpx.Response(202)

    sender = ingest.Sender("http://ops.test", "t", window_sec=1, maxsize=2, transport=httpx.MockTransport(handler))
    with caplog.at_level(logging.WARNING, logger="app.core.ingest"):
        sender.start()
        sender.send_event({"n": 1})
        assert entered.wait(5)
        for n in (2, 3, 4):
            sender.send_event({"n": n})
        release.set()
        _wait_for(lambda: any("dropped=1" in r.getMessage() for r in caplog.records))
        sender.stop()

    assert batches == [[1], [2, 3]]


def test_nothing_is_sent_without_url():
    calls = []
    sender = ingest.Sender("", "", transport=httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(202)))
    sender.start()
    sender.send_event({"n": 1})
    sender.count_request(500)
    sender.stop()

    assert calls == []
    assert "ops-ingest" not in {t.name for t in threading.enumerate()}
