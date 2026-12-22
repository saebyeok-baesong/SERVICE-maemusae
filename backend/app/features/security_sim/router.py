"""로그인 버스트 공격 시뮬레이션 및 와치냥 통합 API 전송 테스트 라우터.

SECURITY_SIM_ENABLED=true 이고 APP_ENV != production 일 때만 앱에 마운트됩니다.
"""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from app.audit.login_burst import (
    DEFAULT_ATTACKER_IP,
    DEFAULT_TARGET_LOGIN_ID,
    MAX_BATCH,
    PRESETS,
    SERVICE,
    LoginBurstConfig,
    build_login_burst_events,
    normalize_environment,
    send_events_to_ops,
)
from app.core.config import settings

router = APIRouter(prefix="/security-sim", tags=["security-sim"])


class LoginBurstRequest(BaseModel):
    """로그인 버스트 공격 시뮬레이션 요청 양식."""

    preset: Literal["a01", "surge"] = Field(
        default="a01",
        description="버스트 프리셋: a01(단일 계정 잠금 5건) 또는 surge(5분 50건 초과 폭주 55건)",
        examples=["a01"],
    )
    attempts: int | None = Field(
        default=None,
        ge=1,
        le=MAX_BATCH,
        description="총 로그인 실패 이벤트 수 (비우면 프리셋 기본값 사용)",
        examples=[5],
    )
    accounts: int | None = Field(
        default=None,
        ge=1,
        le=100,
        description="공격 대상 테스트 계정 수 (비우면 프리셋 기본값 사용)",
        examples=[1],
    )
    lock_threshold: int | None = Field(
        default=None,
        ge=0,
        le=100,
        description="계정 잠금 기준 실패 횟수 (0이면 잠금 미발생, 비우면 서버 설정 사용)",
        examples=[5],
    )
    target_login_id: str = Field(
        default=DEFAULT_TARGET_LOGIN_ID,
        min_length=1,
        max_length=64,
        description="HMAC 가명화 전 테스트용 로그인 아이디 (원문은 로그에 남지 않음)",
        examples=[DEFAULT_TARGET_LOGIN_ID],
    )
    attacker_ip: str = Field(
        default=DEFAULT_ATTACKER_IP,
        max_length=64,
        description="HMAC 가명화 전 테스트용 공격자 IP (RFC 5737 테스트 대역 권장)",
        examples=[DEFAULT_ATTACKER_IP],
    )
    interval_ms: int = Field(
        default=150,
        ge=0,
        le=60_000,
        description="연속 이벤트 사이의 timestamp 간격(밀리초)",
        examples=[150],
    )
    dry_run: bool = Field(
        default=False,
        description="true 면 통합 API 로 보내지 않고 생성된 이벤트만 검증·반환",
        examples=[False],
    )
    include_events: bool = Field(
        default=False,
        description="true 면 생성된 공통 이벤트 1.0 JSON 배열을 응답에 포함",
        examples=[False],
    )


class LoginBurstResponse(BaseModel):
    """로그인 버스트 공격 시뮬레이션 및 통합 API 전송 결과."""

    service: str = Field(description="공통 이벤트 service 값 (매무새 토큰 고정값)", examples=[SERVICE])
    preset: str = Field(description="실행한 버스트 프리셋", examples=["a01"])
    dry_run: bool = Field(description="드라이런 여부", examples=[False])
    generated_count: int = Field(description="생성한 공통 이벤트 1.0 총 건수", examples=[5])
    a01_lock_triggers: int = Field(
        description="ops-api 에서 A-01 보안 사건 생성 조건(failed_count == lock_threshold)을 만족한 이벤트 수",
        examples=[1],
    )
    delivered: bool = Field(description="통합 API 전송 성공 여부", examples=[True])
    target_url: str | None = Field(default=None, description="전송한 통합 API 주소")
    received: int = Field(default=0, description="통합 API 가 접수한 이벤트 수", examples=[5])
    stored: int = Field(default=0, description="통합 API 히스토리에 새로 저장된 행 수", examples=[0])
    opened: list[str] = Field(
        default_factory=list,
        description="통합 API 가 새로 연 보안 사건 번호 목록 (INC-YYYYMMDD-NNN)",
        examples=[["INC-20261222-001"]],
    )
    events: list[dict[str, Any]] | None = Field(
        default=None,
        description="include_events=true 또는 dry_run=true 일 때 포함되는 공통 이벤트 1.0 목록",
    )


@router.post(
    "/login-burst",
    response_model=LoginBurstResponse,
    summary="로그인 버스트 공격 로그 생성 및 와치냥 통합 API 전송 (개발·테스트 전용)",
)
def run_login_burst(body: LoginBurstRequest) -> LoginBurstResponse:
    if settings.app_env == "production" or not settings.security_sim_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="보안 시뮬레이션 엔드포인트가 비활성화되어 있습니다.",
        )

    preset_cfg = PRESETS[body.preset]
    attempts = preset_cfg["attempts"] if body.attempts is None else body.attempts
    accounts = preset_cfg["accounts"] if body.accounts is None else body.accounts
    lock_threshold = (
        settings.login_lock_max_attempts
        if body.lock_threshold is None and body.preset == "a01"
        else (preset_cfg["lock_threshold"] if body.lock_threshold is None else body.lock_threshold)
    )

    config = LoginBurstConfig(
        attempts=attempts,
        accounts=accounts,
        lock_threshold=lock_threshold,
        target_login_id=body.target_login_id,
        attacker_ip=body.attacker_ip,
        environment=normalize_environment(settings.app_env),
        tenant_id=settings.audit_tenant_id,
        hmac_key=settings.audit_hmac_key,
        interval_ms=body.interval_ms,
    )
    events = build_login_burst_events(config)
    a01_locks = sum(
        1
        for ev in events
        if ev["security"]["rule_id"] == "A-01"
        and ev["security"]["lock_threshold"] is not None
        and ev["security"]["failed_count"] == ev["security"]["lock_threshold"]
    )

    if body.dry_run:
        return LoginBurstResponse(
            service=SERVICE,
            preset=body.preset,
            dry_run=True,
            generated_count=len(events),
            a01_lock_triggers=a01_locks,
            delivered=False,
            events=events,
        )

    if not settings.ops_ingest_url.strip() or not settings.ops_ingest_token.strip():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="OPS_INGEST_URL 또는 OPS_INGEST_TOKEN 이 설정되지 않았습니다.",
        )

    result = send_events_to_ops(
        events,
        ops_url=settings.ops_ingest_url,
        ops_token=settings.ops_ingest_token,
    )
    if not result.delivered:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"통합 API 전송 실패: {result.error}",
        )

    return LoginBurstResponse(
        service=SERVICE,
        preset=body.preset,
        dry_run=False,
        generated_count=len(events),
        a01_lock_triggers=a01_locks,
        delivered=True,
        target_url=result.target_url,
        received=result.received,
        stored=result.stored,
        opened=result.opened,
        events=events if body.include_events else None,
    )
