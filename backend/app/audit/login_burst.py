"""로그인 버스트 공격 테스트 모듈 및 와치냥 통합 API(ops-api) 전송기.

SPEC 공통 이벤트 형식 1.0(71개 고정 키)과 service-ingest.md 계약을 따릅니다.
- 전송 주소: POST <OPS_INGEST_URL>/api/v1/events
- 인증 헤더: Authorization: Bearer <OPS_INGEST_TOKEN> (ops-api 의 MAEMUSAE_TOKEN)
- 요청 본문: {"events": [{"event": <공통 이벤트 1.0>}, ...]} (배치당 최대 500건)
- service 고정값: "maemusae-api" (매무새 토큰에 바인딩)

사용 예시 (backend/ 디렉터리에서):
  # 1) 드라이런으로 생성되는 공통 이벤트 1.0 JSON 확인 (A-01 단일 계정 잠금 5건)
  uv run python -m app.audit.login_burst --preset a01 --dry-run --print-events

  # 2) 통합 API(포트포워딩 또는 클러스터 내부)로 A-01 로그인 버스트 전송 → INC 사건 생성 확인
  uv run python -m app.audit.login_burst --preset a01 \\
    --ops-url http://127.0.0.1:8000 --ops-token "$OPS_INGEST_TOKEN"

  # 3) 5분 50건 초과 로그인 실패 폭주(SecurityLoginFailureSurge + A-01) 전송
  uv run python -m app.audit.login_burst --preset surge \\
    --ops-url http://127.0.0.1:8000 --ops-token "$OPS_INGEST_TOKEN"

  # 4) 실행 중인 매무새 /api/auth/login 엔드포인트에 실제 버스트 공격 수행
  uv run python -m app.audit.login_burst --mode login-api --preset a01 \\
    --maemusae-url http://127.0.0.1:8000 --target-login-id victim01
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import httpx

SERVICE = "maemusae-api"
MAX_BATCH = 500
DEFAULT_TENANT_ID = "watchnyang-default"
DEFAULT_HMAC_KEY = "change-me-to-a-separate-audit-log-hmac-key-32bytes"
DEFAULT_TARGET_LOGIN_ID = "burst-test-user"
DEFAULT_ATTACKER_IP = "203.0.113.10"  # RFC 5737 TEST-NET-3 (테스트 전용 문서화 대역)
DEFAULT_WRONG_PASSWORD = "burst-invalid-password-1!"

_ENVIRONMENT_MAP = {"dev": "development"}
_VALID_ENVIRONMENTS = frozenset({"production", "development", "local", "test"})

PresetName = Literal["a01", "surge"]

PRESETS: dict[PresetName, dict[str, int]] = {
    # 단일 계정 연속 5회 실패 → 5회차 ACCOUNT_LOCKED + rule_id="A-01" (ops-api 즉시 사건 생성)
    "a01": {"attempts": 5, "accounts": 1, "lock_threshold": 5},
    # 5분 내 50건 초과 로그인 실패 폭주 → A-01 사건 생성 + Prometheus SecurityLoginFailureSurge 트리거
    "surge": {"attempts": 55, "accounts": 1, "lock_threshold": 5},
}


@dataclass(frozen=True)
class RuntimeDefaults:
    ops_ingest_url: str = ""
    ops_ingest_token: str = ""
    audit_hmac_key: str = DEFAULT_HMAC_KEY
    audit_tenant_id: str = DEFAULT_TENANT_ID
    environment: str = "development"
    login_lock_max_attempts: int = 5


def _parse_dotenv(path: Path) -> dict[str, str]:
    """DATABASE_URL 없이도 독립 CLI 에서 .env 값을 안전하게 읽습니다."""
    if not path.is_file():
        return {}
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        elif " #" in val:
            val = val.split(" #", 1)[0].strip()
        values[key] = val
    return values


def normalize_environment(raw: str | None) -> str:
    candidate = (raw or "development").strip().lower()
    candidate = _ENVIRONMENT_MAP.get(candidate, candidate)
    return candidate if candidate in _VALID_ENVIRONMENTS else "development"


def load_runtime_defaults() -> RuntimeDefaults:
    """FastAPI 앱 실행 중이면 app.core.config.settings 를, 독립 CLI 면 환경변수/.env 를 읽습니다."""
    if "app.core.config" in sys.modules:
        cfg = sys.modules["app.core.config"].settings
        return RuntimeDefaults(
            ops_ingest_url=cfg.ops_ingest_url,
            ops_ingest_token=cfg.ops_ingest_token,
            audit_hmac_key=cfg.audit_hmac_key,
            audit_tenant_id=cfg.audit_tenant_id,
            environment=normalize_environment(cfg.app_env),
            login_lock_max_attempts=cfg.login_lock_max_attempts,
        )

    env_file_values = _parse_dotenv(Path(__file__).resolve().parents[2] / ".env")

    def _get(name: str, fallback: str = "") -> str:
        if name in os.environ:
            return os.environ[name]
        return env_file_values.get(name, fallback)

    raw_lock = _get("LOGIN_LOCK_MAX_ATTEMPTS", "5").strip()
    try:
        lock_attempts = max(0, int(raw_lock))
    except ValueError:
        lock_attempts = 5

    return RuntimeDefaults(
        ops_ingest_url=_get("OPS_INGEST_URL", ""),
        ops_ingest_token=_get("OPS_INGEST_TOKEN", ""),
        audit_hmac_key=_get("AUDIT_HMAC_KEY", DEFAULT_HMAC_KEY) or DEFAULT_HMAC_KEY,
        audit_tenant_id=_get("AUDIT_TENANT_ID", DEFAULT_TENANT_ID) or DEFAULT_TENANT_ID,
        environment=normalize_environment(_get("APP_ENV", "development")),
        login_lock_max_attempts=lock_attempts,
    )


def resolve_ops_events_url(url: str) -> str:
    """베이스 URL 또는 전체 URL 을 POST /api/v1/events 엔드포인트 주소로 정규화합니다."""
    trimmed = url.strip().rstrip("/")
    if not trimmed:
        return ""
    if trimmed.endswith("/api/v1/events"):
        return trimmed
    return f"{trimmed}/api/v1/events"


def pseudonym_ref(
    kind: str,
    raw: str,
    *,
    hmac_key: str,
    tenant_id: str = DEFAULT_TENANT_ID,
    key_version: str = "v1",
) -> str:
    """SPEC 공통 이벤트 형식 1.0 가명화 규칙(<종류>_v1_<HMAC-SHA256 64hex>)."""
    normalized = raw.strip().lower()
    msg = json.dumps(["audit", tenant_id, kind, normalized], separators=(",", ":")).encode()
    digest = hmac.new(hmac_key.encode(), msg, hashlib.sha256).hexdigest()
    return f"{kind}_{key_version}_{digest}"


def build_common_security_event(
    *,
    event_id: str,
    timestamp: datetime,
    tenant_id: str,
    environment: str,
    event_name: str,
    level: str,
    outcome: str,
    request_id: str | None,
    error_code: str | None,
    rule_id: str | None,
    subject_ref: str | None,
    ip_ref: str | None,
    failed_count: int | None,
    lock_threshold: int | None,
) -> dict[str, Any]:
    """SPEC contracts/schemas/common-event-1.0.schema.json (71개 고정 키) 보안 이벤트 생성."""
    utc_ts = timestamp.astimezone(UTC) if timestamp.tzinfo else timestamp.replace(tzinfo=UTC)
    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "timestamp": utc_ts.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "tenant_id": tenant_id,
        "service": SERVICE,
        "environment": normalize_environment(environment),
        "source": "application",
        "category": "security",
        "event_name": event_name,
        "level": level,
        "outcome": outcome,
        "request_id": request_id,
        "incident_id": None,
        "actor": {"ref": None},
        "error": {"code": error_code},
        "security": {
            "rule_id": rule_id,
            "subject_ref": subject_ref,
            "ip_ref": ip_ref,
            "session_ref": None,
            "resource_type": None,
            "resource_ref": None,
            "failed_count": failed_count,
            "lock_threshold": lock_threshold,
            "revoked_count": None,
        },
        "infra": {
            "alert": dict.fromkeys(("name", "fingerprint", "severity", "status", "group_size", "deduplicated")),
            "target": dict.fromkeys(("cluster", "namespace", "app", "container", "pod")),
            "deploy": dict.fromkeys(("image", "previous", "commit", "deployed_at", "by_rollback")),
            "ai": dict.fromkeys(
                (
                    "node",
                    "model",
                    "tokens_in",
                    "tokens_out",
                    "usd_micros",
                    "cache_hit",
                    "llm_call_id",
                    "doc_count",
                    "spent_usd_micros",
                )
            ),
            "evidence": {"has_stacktrace": None},
            "action": {"type": None, "result": None, "pr": None},
            "elapsed_sec": None,
            "reason_code": None,
            "report_hash": None,
        },
        "privacy": {
            "policy_version": "2.0",
            "key_version": "v1",
            "status": "sanitized",
            "methods": ["field_policy", "hmac"],
        },
    }


@dataclass(frozen=True)
class LoginBurstConfig:
    attempts: int = 5
    accounts: int = 1
    lock_threshold: int = 5
    target_login_id: str = DEFAULT_TARGET_LOGIN_ID
    attacker_ip: str = DEFAULT_ATTACKER_IP
    environment: str = "development"
    tenant_id: str = DEFAULT_TENANT_ID
    hmac_key: str = DEFAULT_HMAC_KEY
    interval_ms: int = 150
    start_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.attempts < 1:
            raise ValueError("attempts 는 1 이상이어야 합니다.")
        if self.accounts < 1:
            raise ValueError("accounts 는 1 이상이어야 합니다.")
        if self.lock_threshold < 0:
            raise ValueError("lock_threshold 는 0 이상이어야 합니다.")
        if self.interval_ms < 0:
            raise ValueError("interval_ms 는 0 이상이어야 합니다.")
        if not self.target_login_id.strip():
            raise ValueError("target_login_id 는 비어 있을 수 없습니다.")
        if not self.hmac_key:
            raise ValueError("hmac_key 는 비어 있을 수 없습니다.")


def target_login_ids(config: LoginBurstConfig) -> list[str]:
    base = config.target_login_id.strip()
    if config.accounts == 1:
        return [base]
    return [f"{base}-{idx:02d}" for idx in range(1, config.accounts + 1)]


def build_login_burst_events(config: LoginBurstConfig) -> list[dict[str, Any]]:
    """로그인 버스트 공격 시나리오의 SPEC 공통 이벤트 1.0 목록을 생성합니다.

    매무새 app/auth/service.py 의 실제 로그인 실패/잠금 기록 규칙과 1:1 동일합니다:
    - 실패 1 ~ (lock_threshold - 1)회: error.code=INVALID_CREDENTIALS, rule_id=None, failed_count=N
    - 실패 lock_threshold 회차(잠금 순간): error.code=ACCOUNT_LOCKED, rule_id="A-01",
      failed_count=lock_threshold, lock_threshold=lock_threshold (ops-api 가 INC 사건 생성)
    - 잠금 이후 추가 시도: error.code=ACCOUNT_LOCKED, rule_id="A-01", failed_count=None, lock_threshold=None
    """
    ids = target_login_ids(config)
    subject_refs = {
        login_id: pseudonym_ref("login", login_id, hmac_key=config.hmac_key, tenant_id=config.tenant_id)
        for login_id in ids
    }
    ip_ref = (
        pseudonym_ref("ip", config.attacker_ip, hmac_key=config.hmac_key, tenant_id=config.tenant_id)
        if config.attacker_ip.strip()
        else None
    )

    if config.start_at is not None:
        base_time = (
            config.start_at.astimezone(UTC) if config.start_at.tzinfo else config.start_at.replace(tzinfo=UTC)
        )
    else:
        span = timedelta(milliseconds=config.interval_ms * (config.attempts - 1))
        base_time = datetime.now(UTC) - span

    per_account_count: dict[str, int] = dict.fromkeys(ids, 0)
    events: list[dict[str, Any]] = []

    for idx in range(config.attempts):
        login_id = ids[idx % len(ids)]
        per_account_count[login_id] += 1
        count = per_account_count[login_id]

        if config.lock_threshold > 0 and count == config.lock_threshold:
            error_code = "ACCOUNT_LOCKED"
            rule_id: str | None = "A-01"
            failed_count: int | None = config.lock_threshold
            lock_threshold: int | None = config.lock_threshold
        elif config.lock_threshold > 0 and count > config.lock_threshold:
            error_code = "ACCOUNT_LOCKED"
            rule_id = "A-01"
            failed_count = None
            lock_threshold = None
        else:
            error_code = "INVALID_CREDENTIALS"
            rule_id = None
            failed_count = count
            lock_threshold = None

        occurred_at = base_time + timedelta(milliseconds=config.interval_ms * idx)
        events.append(
            build_common_security_event(
                event_id=str(uuid.uuid4()),
                timestamp=occurred_at,
                tenant_id=config.tenant_id,
                environment=config.environment,
                event_name="auth.login_failed",
                level="WARN",
                outcome="failure",
                request_id=f"burst-{uuid.uuid4().hex[:12]}",
                error_code=error_code,
                rule_id=rule_id,
                subject_ref=subject_refs[login_id],
                ip_ref=ip_ref,
                failed_count=failed_count,
                lock_threshold=lock_threshold,
            )
        )
    return events


@dataclass(frozen=True)
class OpsSendReport:
    delivered: bool
    target_url: str
    sent: int
    batches: int
    received: int = 0
    stored: int = 0
    opened: list[str] = field(default_factory=list)
    status_codes: list[int] = field(default_factory=list)
    error: str | None = None
    rejected: list[dict[str, Any]] = field(default_factory=list)


def send_events_to_ops(
    events: list[dict[str, Any]],
    *,
    ops_url: str,
    ops_token: str,
    batch_size: int = MAX_BATCH,
    timeout_seconds: float = 5.0,
    transport: httpx.BaseTransport | None = None,
) -> OpsSendReport:
    """생성한 공통 이벤트 1.0 배치를 와치냥 통합 API(POST /api/v1/events)로 전송합니다."""
    target_url = resolve_ops_events_url(ops_url)
    token = ops_token.strip()
    if not target_url:
        raise ValueError("OPS_INGEST_URL 이 비어 있습니다. --ops-url 또는 환경변수를 설정하세요.")
    if not token:
        raise ValueError("OPS_INGEST_TOKEN 이 비어 있습니다. --ops-token 또는 환경변수를 설정하세요.")
    if not events:
        return OpsSendReport(delivered=True, target_url=target_url, sent=0, batches=0)

    chunk_size = max(1, min(batch_size, MAX_BATCH))
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    total_sent = 0
    total_received = 0
    total_stored = 0
    opened: list[str] = []
    status_codes: list[int] = []
    batches = 0

    with httpx.Client(headers=headers, timeout=timeout_seconds, transport=transport) as client:
        for offset in range(0, len(events), chunk_size):
            chunk = events[offset : offset + chunk_size]
            body = {"events": [{"event": ev} for ev in chunk]}
            batches += 1
            try:
                resp = client.post(target_url, json=body)
            except httpx.HTTPError as exc:
                return OpsSendReport(
                    delivered=False,
                    target_url=target_url,
                    sent=total_sent,
                    batches=batches,
                    received=total_received,
                    stored=total_stored,
                    opened=opened,
                    status_codes=status_codes,
                    error=f"{type(exc).__name__}: {exc}",
                )

            status_codes.append(resp.status_code)
            if 200 <= resp.status_code < 300:
                total_sent += len(chunk)
                try:
                    payload = resp.json()
                except ValueError:
                    payload = {}
                if isinstance(payload, dict):
                    total_received += int(payload.get("received", len(chunk)))
                    total_stored += int(payload.get("stored", 0))
                    batch_opened = payload.get("opened")
                    if isinstance(batch_opened, list):
                        opened.extend(str(item) for item in batch_opened)
                continue

            rejected: list[dict[str, Any]] = []
            detail_msg = resp.text[:300]
            try:
                err_payload = resp.json()
                detail = err_payload.get("detail") if isinstance(err_payload, dict) else None
                if isinstance(detail, dict) and isinstance(detail.get("rejected"), list):
                    rejected = detail["rejected"]
                    detail_msg = json.dumps(rejected, ensure_ascii=False)[:300]
                elif isinstance(detail, str):
                    detail_msg = detail
            except ValueError:
                pass

            return OpsSendReport(
                delivered=False,
                target_url=target_url,
                sent=total_sent,
                batches=batches,
                received=total_received,
                stored=total_stored,
                opened=opened,
                status_codes=status_codes,
                error=f"HTTP {resp.status_code}: {detail_msg}",
                rejected=rejected,
            )

    return OpsSendReport(
        delivered=True,
        target_url=target_url,
        sent=total_sent,
        batches=batches,
        received=total_received,
        stored=total_stored,
        opened=opened,
        status_codes=status_codes,
    )


@dataclass(frozen=True)
class LoginApiBurstReport:
    target_url: str
    attempts: int
    status_counts: dict[int, int]
    errors: list[str] = field(default_factory=list)


def fire_login_api_burst(
    config: LoginBurstConfig,
    *,
    maemusae_url: str,
    wrong_password: str = DEFAULT_WRONG_PASSWORD,
    delay_ms: int = 0,
    timeout_seconds: float = 5.0,
    transport: httpx.BaseTransport | None = None,
) -> LoginApiBurstReport:
    """실행 중인 매무새 POST /api/auth/login 에 로그인 버스트 요청을 실제로 전송합니다."""
    base = maemusae_url.strip().rstrip("/")
    if not base:
        raise ValueError("maemusae_url 이 비어 있습니다.")
    login_url = base if base.endswith("/api/auth/login") else f"{base}/api/auth/login"

    ids = target_login_ids(config)
    headers: dict[str, str] = {"Content-Type": "application/json"}
    if config.attacker_ip.strip():
        headers["X-Forwarded-For"] = config.attacker_ip.strip()

    status_counts: dict[int, int] = {}
    errors: list[str] = []

    with httpx.Client(headers=headers, timeout=timeout_seconds, transport=transport) as client:
        for idx in range(config.attempts):
            login_id = ids[idx % len(ids)]
            try:
                resp = client.post(login_url, json={"user_id": login_id, "password": wrong_password})
                status_counts[resp.status_code] = status_counts.get(resp.status_code, 0) + 1
            except httpx.HTTPError as exc:
                errors.append(f"#{idx + 1} {type(exc).__name__}: {exc}")
            if delay_ms > 0 and idx + 1 < config.attempts:
                time.sleep(delay_ms / 1000.0)

    return LoginApiBurstReport(
        target_url=login_url,
        attempts=config.attempts,
        status_counts=status_counts,
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SERVICE-maemusae 로그인 버스트 공격 테스트 및 와치냥 통합 API(POST /api/v1/events) 전송 CLI"
    )
    parser.add_argument(
        "--preset",
        choices=tuple(PRESETS.keys()),
        default="a01",
        help="버스트 프리셋: a01(단일 계정 잠금 5건, 기본) | surge(5분 50건 초과 폭주 55건)",
    )
    parser.add_argument(
        "--mode",
        choices=("direct", "login-api"),
        default="direct",
        help="direct: 공통 이벤트 1.0 생성 후 ops-api 직접 전송 (기본) | login-api: 매무새 /api/auth/login 직접 타격",
    )
    parser.add_argument("--attempts", type=int, default=None, help="총 실패 시도 횟수 (미지정 시 프리셋 값 사용)")
    parser.add_argument("--accounts", type=int, default=None, help="대상 테스트 계정 수 (미지정 시 프리셋 값 사용)")
    parser.add_argument("--lock-threshold", type=int, default=None, help="계정 잠금 기준 횟수 (0이면 잠금 미발생)")
    parser.add_argument("--target-login-id", default=DEFAULT_TARGET_LOGIN_ID, help="가명화 전 테스트용 로그인 ID")
    parser.add_argument("--attacker-ip", default=DEFAULT_ATTACKER_IP, help="가명화 전 테스트용 공격자 IP")
    parser.add_argument(
        "--environment",
        choices=tuple(sorted(_VALID_ENVIRONMENTS)),
        default=None,
        help="공통 이벤트 environment 값 (미지정 시 APP_ENV 사용)",
    )
    parser.add_argument("--interval-ms", type=int, default=150, help="direct 모드 이벤트 timestamp 간격(ms)")
    parser.add_argument("--delay-ms", type=int, default=0, help="login-api 모드 요청 간 지연(ms)")
    parser.add_argument("--batch-size", type=int, default=MAX_BATCH, help="ops-api 배치 크기 (최대 500)")
    parser.add_argument("--ops-url", default="", help="통합 API URL (비우면 OPS_INGEST_URL 사용)")
    parser.add_argument("--ops-token", default="", help="통합 API Bearer 토큰 (비우면 OPS_INGEST_TOKEN 사용)")
    parser.add_argument("--maemusae-url", default="http://127.0.0.1:8000", help="login-api 모드 매무새 서버 주소")
    parser.add_argument("--wrong-password", default=DEFAULT_WRONG_PASSWORD, help="login-api 모드 오입력 비밀번호")
    parser.add_argument("--timeout", type=float, default=5.0, help="HTTP 타임아웃(초)")
    parser.add_argument("--dry-run", action="store_true", help="실제 HTTP 전송 없이 이벤트만 생성·확인")
    parser.add_argument("--print-events", action="store_true", help="생성된 공통 이벤트 1.0 JSON 을 출력")
    parser.add_argument("--output", type=Path, default=None, help="생성된 이벤트 배열을 JSON 파일로 저장")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    defaults = load_runtime_defaults()
    preset = PRESETS[args.preset]
    attempts = preset["attempts"] if args.attempts is None else args.attempts
    accounts = preset["accounts"] if args.accounts is None else args.accounts
    lock_threshold = (
        defaults.login_lock_max_attempts
        if args.lock_threshold is None and args.preset == "a01"
        else (preset["lock_threshold"] if args.lock_threshold is None else args.lock_threshold)
    )

    config = LoginBurstConfig(
        attempts=attempts,
        accounts=accounts,
        lock_threshold=lock_threshold,
        target_login_id=args.target_login_id,
        attacker_ip=args.attacker_ip,
        environment=args.environment or defaults.environment,
        tenant_id=defaults.audit_tenant_id,
        hmac_key=defaults.audit_hmac_key,
        interval_ms=args.interval_ms,
    )

    if args.mode == "login-api":
        if args.dry_run:
            print(
                f"[DRY-RUN][login-api] target={args.maemusae_url.rstrip('/')}/api/auth/login "
                f"attempts={config.attempts} accounts={config.accounts}"
            )
            return 0
        report = fire_login_api_burst(
            config,
            maemusae_url=args.maemusae_url,
            wrong_password=args.wrong_password,
            delay_ms=args.delay_ms,
            timeout_seconds=args.timeout,
        )
        print(
            f"[login-api 완료] url={report.target_url} attempts={report.attempts} "
            f"statuses={report.status_counts} errors={len(report.errors)}"
        )
        for err in report.errors[:5]:
            print(f"  ! {err}")
        return 0 if not report.errors else 1

    events = build_login_burst_events(config)
    lock_events = [
        ev
        for ev in events
        if ev["security"]["rule_id"] == "A-01"
        and ev["security"]["lock_threshold"] is not None
        and ev["security"]["failed_count"] == ev["security"]["lock_threshold"]
    ]

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(events, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"[파일 저장] {args.output} ({len(events)}건)")

    if args.print_events:
        print(json.dumps({"events": [{"event": ev} for ev in events]}, ensure_ascii=False, indent=2))

    print(
        f"[생성 완료] preset={args.preset} events={len(events)} accounts={config.accounts} "
        f"a01_lock_triggers={len(lock_events)} service={SERVICE} env={config.environment}"
    )

    if args.dry_run:
        print("[DRY-RUN] 통합 API 전송 생략")
        return 0

    ops_url = (args.ops_url or defaults.ops_ingest_url).strip()
    ops_token = (args.ops_token or defaults.ops_ingest_token).strip()
    try:
        result = send_events_to_ops(
            events,
            ops_url=ops_url,
            ops_token=ops_token,
            batch_size=args.batch_size,
            timeout_seconds=args.timeout,
        )
    except ValueError as exc:
        print(f"[설정 오류] {exc}", file=sys.stderr)
        return 2

    if result.delivered:
        print(
            f"[전송 성공] url={result.target_url} batches={result.batches} "
            f"sent={result.sent} received={result.received} stored={result.stored} "
            f"opened={result.opened}"
        )
        return 0

    print(
        f"[전송 실패] url={result.target_url} status_codes={result.status_codes} "
        f"sent={result.sent}/{len(events)} error={result.error}",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
