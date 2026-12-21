"""앞단 프록시 대역(FORWARDED_ALLOW_IPS)에 따라 감사 로그의 접속자 IP 가 정해지는지 확인합니다.

운영과 같은 길을 지나도록 uvicorn 이 환경 변수를 읽어 감싼 앱에 요청을 보냅니다.
"""

import json
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.audit.models import AuditLog
from app.audit.service import hmac_ref
from app.core.database import get_db
from app.main import app

ALB_SUBNETS = "10.50.200.0/24,10.50.201.0/24"
VISITOR = "203.0.113.7"


@pytest.fixture
def audit_ip_ref(db, monkeypatch):
    """peer 에서 X-Forwarded-For 를 붙여 로그인에 실패했을 때 감사 로그에 남는 ip_ref"""

    def _login(peer: str, forwarded_for: str, allow_ips: str | None = ALB_SUBNETS) -> str | None:
        if allow_ips is None:
            monkeypatch.delenv("FORWARDED_ALLOW_IPS", raising=False)
        else:
            monkeypatch.setenv("FORWARDED_ALLOW_IPS", allow_ips)
        config = uvicorn.Config(app, proxy_headers=True, log_config=None)
        config.load()
        client = TestClient(config.loaded_app, client=(peer, 40000))
        response = client.post(
            "/api/auth/login",
            json={"user_id": "nobody01", "password": "bad-pass"},
            headers={"X-Forwarded-For": forwarded_for},
        )
        assert response.status_code == 401, response.text
        return db.scalars(select(AuditLog).order_by(AuditLog.seq.desc())).first().ip_ref

    app.dependency_overrides[get_db] = lambda: db
    yield _login
    app.dependency_overrides.clear()


@pytest.mark.parametrize("peer", ["10.50.200.15", "10.50.201.15"])
def test_allowed_range_uses_forwarded_visitor_ip(audit_ip_ref, peer):
    assert audit_ip_ref(peer, VISITOR) == hmac_ref("ip", VISITOR)


def test_outside_range_ignores_forwarded_for(audit_ip_ref):
    assert audit_ip_ref("10.50.0.20", VISITOR) == hmac_ref("ip", "10.50.0.20")


def test_visitor_cannot_forge_ip_through_allowed_proxy(audit_ip_ref):
    # ALB 는 접속자가 보낸 값 뒤에 실제 주소를 붙입니다
    assert audit_ip_ref("10.50.200.15", f"198.51.100.1, {VISITOR}") == hmac_ref("ip", VISITOR)


def test_without_env_only_localhost_is_trusted(audit_ip_ref):
    assert audit_ip_ref("10.50.200.15", VISITOR, allow_ips=None) == hmac_ref("ip", "10.50.200.15")
    assert audit_ip_ref("127.0.0.1", VISITOR, allow_ips=None) == hmac_ref("ip", VISITOR)


def test_image_command_leaves_range_to_env():
    dockerfile = (Path(__file__).resolve().parents[2] / "Dockerfile").read_text(encoding="utf-8")
    cmd = next(line for line in dockerfile.splitlines() if line.startswith("CMD "))
    command = json.loads(cmd.removeprefix("CMD "))[-1]
    assert "--proxy-headers" in command
    # 실행 옵션이 있으면 환경 변수보다 먼저라 대역 설정이 무시됩니다
    assert "--forwarded-allow-ips" not in command
