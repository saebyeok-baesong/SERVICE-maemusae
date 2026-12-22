"""로그인 버스트 공격 시뮬레이터 및 와치냥 통합 API(POST /api/v1/events) 전송 테스트."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from app.audit.login_burst import (
    MAX_BATCH,
    SERVICE,
    LoginBurstConfig,
    build_login_burst_events,
    fire_login_api_burst,
    main,
    pseudonym_ref,
    resolve_ops_events_url,
    send_events_to_ops,
)

SCHEMA_PATH = Path(__file__).with_name("common-event-1.0.schema.json")
VALIDATOR = Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


def _key_paths(value: object, prefix: str = "") -> list[str]:
    if not isinstance(value, dict):
        return []
    out: list[str] = []
    for key, nested in value.items():
        path = f"{prefix}.{key}" if prefix else key
        out.append(path)
        out.extend(_key_paths(nested, path))
    return sorted(out)


def test_a01_burst_events_match_common_event_schema_and_zero_pii():
    cfg = LoginBurstConfig(
        attempts=7,
        accounts=1,
        lock_threshold=5,
        target_login_id="victim_secret_01",
        attacker_ip="203.0.113.42",
        environment="dev",
        hmac_key="test-audit-hmac-key-for-login-burst-32bytes",
        start_at=datetime(2026, 12, 22, 1, 0, 0, tzinfo=UTC),
        interval_ms=250,
    )
    events = build_login_burst_events(cfg)
    assert len(events) == 7

    for ev in events:
        errors = [e.message for e in VALIDATOR.iter_errors(ev)]
        assert errors == [], f"스키마 위반: {errors}"
        assert len(_key_paths(ev)) == 71
        assert ev["service"] == SERVICE == "maemusae-api"
        assert ev["environment"] == "development"
        assert ev["category"] == "security"
        assert ev["event_name"] == "auth.login_failed"
        assert ev["level"] == "WARN"
        assert ev["outcome"] == "failure"
        assert ev["actor"] == {"ref": None}
        assert ev["incident_id"] is None

    dumped = json.dumps(events, ensure_ascii=False)
    assert "victim_secret_01" not in dumped
    assert "203.0.113.42" not in dumped

    # 1~4회차: 잠금 전 실패
    for idx in range(4):
        assert events[idx]["error"]["code"] == "INVALID_CREDENTIALS"
        assert events[idx]["security"]["rule_id"] is None
        assert events[idx]["security"]["failed_count"] == idx + 1
        assert events[idx]["security"]["lock_threshold"] is None

    # 5회차: 잠금 순간 → ops-api A-01 사건 생성 조건 충족
    lock_ev = events[4]
    assert lock_ev["error"]["code"] == "ACCOUNT_LOCKED"
    assert lock_ev["security"]["rule_id"] == "A-01"
    assert lock_ev["security"]["failed_count"] == 5
    assert lock_ev["security"]["lock_threshold"] == 5

    # 6~7회차: 잠금 이후 추가 시도 → 사건 중복 생성 없이 카운터만 증가
    for idx in (5, 6):
        assert events[idx]["error"]["code"] == "ACCOUNT_LOCKED"
        assert events[idx]["security"]["rule_id"] == "A-01"
        assert events[idx]["security"]["failed_count"] is None
        assert events[idx]["security"]["lock_threshold"] is None

    # 동일 계정/IP 는 결정적 가명 유지
    assert len({ev["security"]["subject_ref"] for ev in events}) == 1
    assert len({ev["security"]["ip_ref"] for ev in events}) == 1
    assert events[0]["security"]["subject_ref"] == pseudonym_ref(
        "login", "victim_secret_01", hmac_key=cfg.hmac_key, tenant_id=cfg.tenant_id
    )
    assert events[0]["security"]["ip_ref"] == pseudonym_ref(
        "ip", "203.0.113.42", hmac_key=cfg.hmac_key, tenant_id=cfg.tenant_id
    )


def test_surge_preset_exceeds_50_failures_with_single_a01_lock_trigger():
    cfg = LoginBurstConfig(attempts=55, accounts=1, lock_threshold=5, environment="production")
    events = build_login_burst_events(cfg)

    assert len(events) == 55
    for ev in events:
        assert list(VALIDATOR.iter_errors(ev)) == []

    lock_triggers = [
        ev
        for ev in events
        if ev["security"]["rule_id"] == "A-01"
        and ev["security"]["lock_threshold"] is not None
        and ev["security"]["failed_count"] == ev["security"]["lock_threshold"]
    ]
    assert len(lock_triggers) == 1


def test_send_events_to_ops_posts_bearer_token_and_chunks_batches():
    events = build_login_burst_events(LoginBurstConfig(attempts=5, accounts=1, lock_threshold=5))
    captured: list[tuple[str, str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        captured.append((str(request.url), request.headers["authorization"], body))
        has_lock = any(
            item["event"]["security"]["rule_id"] == "A-01"
            and item["event"]["security"]["failed_count"] == item["event"]["security"]["lock_threshold"]
            for item in body["events"]
        )
        return httpx.Response(
            200,
            json={
                "stored": 0,
                "received": len(body["events"]),
                "opened": ["INC-20261222-001"] if has_lock else [],
            },
        )

    report = send_events_to_ops(
        events,
        ops_url="http://ops-api.watchnyang.svc.cluster.local:8000",
        ops_token="maemusae-secret-token",
        batch_size=2,
        transport=httpx.MockTransport(handler),
    )

    assert report.delivered is True
    assert report.target_url == "http://ops-api.watchnyang.svc.cluster.local:8000/api/v1/events"
    assert report.batches == 3
    assert report.sent == 5
    assert report.received == 5
    assert report.opened == ["INC-20261222-001"]
    assert report.status_codes == [200, 200, 200]
    assert {auth for _, auth, _ in captured} == {"Bearer maemusae-secret-token"}
    assert [len(body["events"]) for _, _, body in captured] == [2, 2, 1]
    assert all("origin" not in item for _, _, body in captured for item in body["events"])


def test_send_events_to_ops_surfaces_400_rejected_and_401_errors():
    events = build_login_burst_events(LoginBurstConfig(attempts=1, lock_threshold=5))

    def reject_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"detail": {"rejected": [{"index": 0, "reason": "service: origin"}]}})

    res_400 = send_events_to_ops(
        events,
        ops_url="http://127.0.0.1:8000/api/v1/events",
        ops_token="tok",
        transport=httpx.MockTransport(reject_handler),
    )
    assert res_400.delivered is False
    assert res_400.status_codes == [400]
    assert res_400.rejected == [{"index": 0, "reason": "service: origin"}]

    def unauth_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"detail": "invalid token"})

    res_401 = send_events_to_ops(
        events,
        ops_url="http://127.0.0.1:8000",
        ops_token="wrong",
        transport=httpx.MockTransport(unauth_handler),
    )
    assert res_401.delivered is False
    assert res_401.status_codes == [401]
    assert "401" in (res_401.error or "")


def test_fire_login_api_burst_targets_maemusae_login_endpoint():
    seen: list[tuple[str, dict, str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append((str(request.url), body, request.headers.get("x-forwarded-for")))
        status_code = 429 if len(seen) >= 5 else 401
        return httpx.Response(status_code, json={"code": "ACCOUNT_LOCKED" if status_code == 429 else "INVALID_CREDENTIALS"})

    report = fire_login_api_burst(
        LoginBurstConfig(attempts=6, accounts=1, target_login_id="victim01", attacker_ip="203.0.113.99"),
        maemusae_url="http://127.0.0.1:8000",
        transport=httpx.MockTransport(handler),
    )
    assert report.target_url == "http://127.0.0.1:8000/api/auth/login"
    assert report.status_counts == {401: 4, 429: 2}
    assert report.errors == []
    assert all(xff == "203.0.113.99" for _, _, xff in seen)


def test_resolve_ops_events_url_handles_base_and_full_url():
    assert resolve_ops_events_url("http://ops-api:8000") == "http://ops-api:8000/api/v1/events"
    assert resolve_ops_events_url("http://ops-api:8000/") == "http://ops-api:8000/api/v1/events"
    assert resolve_ops_events_url("http://ops-api:8000/api/v1/events") == "http://ops-api:8000/api/v1/events"
    assert resolve_ops_events_url("") == ""


def test_cli_dry_run_writes_valid_schema_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    out_file = tmp_path / "burst.json"
    code = main(["--preset", "a01", "--dry-run", "--output", str(out_file)])
    assert code == 0

    stdout = capsys.readouterr().out
    assert "preset=a01 events=5" in stdout
    assert "a01_lock_triggers=1" in stdout

    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(saved) == 5
    for ev in saved:
        assert list(VALIDATOR.iter_errors(ev)) == []


def test_security_sim_router_dry_run_and_production_guard(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://u:p@localhost:5432/meerkit_test")
    monkeypatch.setenv("JWT_SECRET_KEY", "x" * 40)

    from app.core.config import Settings, settings
    from app.features.security_sim.router import router

    sim_app = FastAPI()
    sim_app.include_router(router, prefix="/api")

    # 비활성 상태에서는 403
    monkeypatch.setattr(settings, "security_sim_enabled", False)
    monkeypatch.setattr(settings, "app_env", "local")
    client = TestClient(sim_app)
    assert client.post("/api/security-sim/login-burst", json={"preset": "a01", "dry_run": True}).status_code == 403

    # 로컬 + 활성 상태에서는 dry_run 성공 및 스키마 검증 통과
    monkeypatch.setattr(settings, "security_sim_enabled", True)
    resp = client.post("/api/security-sim/login-burst", json={"preset": "a01", "dry_run": True})
    assert resp.status_code == 200
    data = resp.json()
    assert data["service"] == SERVICE
    assert data["generated_count"] == 5
    assert data["a01_lock_triggers"] == 1
    assert data["delivered"] is False
    assert len(data["events"]) == 5
    for ev in data["events"]:
        assert list(VALIDATOR.iter_errors(ev)) == []

    # 운영(production)에서는 실행 차단 + 시작 설정 검사 실패
    monkeypatch.setattr(settings, "app_env", "production")
    assert client.post("/api/security-sim/login-burst", json={"preset": "a01", "dry_run": True}).status_code == 403

    prod = Settings(
        _env_file=None,
        app_env="production",
        database_url="postgresql+psycopg://u:p@db.example.com:5432/meerkit",
        jwt_secret_key="x" * 64,
        audit_hmac_key="a" * 64,
        cookie_secure=True,
        cors_origins="https://meerkit.example.com",
        mail_backend="smtp",
        frontend_base_url="https://meerkit.example.com",
        security_sim_enabled=True,
    )
    assert any("SECURITY_SIM_ENABLED" in p for p in prod.production_problems())
    assert MAX_BATCH == 500
