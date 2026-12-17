"""SPEC 공통 이벤트 형식 1.0 (contracts/common-event-format.md). 키를 빼지 않고 값이 없으면 null 을 넣습니다."""

import os
import re
import uuid
from datetime import UTC, datetime

from app.core.config import settings
from app.core.request_context import get_request_id

SERVICE = "maemusae-api"
_ENVIRONMENT = {"dev": "development"}


def build_event(
    *,
    event_id: str,
    timestamp: datetime,
    event_name: str,
    category: str,
    level: str,
    outcome: str,
    request_id: str | None,
    incident_id: str | None = None,
    actor_ref: str | None = None,
    error_code: str | None = None,
    rule_id: str | None = None,
    subject_ref: str | None = None,
    ip_ref: str | None = None,
    session_ref: str | None = None,
    resource_type: str | None = None,
    resource_ref: str | None = None,
    failed_count: int | None = None,
    lock_threshold: int | None = None,
    revoked_count: int | None = None,
) -> dict:
    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "timestamp": timestamp.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "tenant_id": settings.audit_tenant_id,
        "service": SERVICE,
        "environment": _ENVIRONMENT.get(settings.app_env, settings.app_env),
        "source": "application",
        "category": category,
        "event_name": event_name,
        "level": level,
        "outcome": outcome,
        "request_id": request_id,
        "incident_id": incident_id,
        "actor": {"ref": actor_ref},
        "error": {"code": error_code},
        "security": {
            "rule_id": rule_id,
            "subject_ref": subject_ref,
            "ip_ref": ip_ref,
            "session_ref": session_ref,
            "resource_type": resource_type,
            "resource_ref": resource_ref,
            "failed_count": failed_count,
            "lock_threshold": lock_threshold,
            "revoked_count": revoked_count,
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


def unhandled_exception_event(exc: BaseException) -> dict:
    """SPEC contracts/service-ingest.md §1 의 app.exception.unhandled"""
    name = type(exc).__name__.strip("_")
    event = build_event(
        event_id=str(uuid.uuid4()),
        timestamp=datetime.now(UTC),
        event_name="app.exception.unhandled",
        category="application",
        level="ERROR",
        outcome="failure",
        request_id=get_request_id(),
        error_code=re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name).upper()[:64],
    )
    event["infra"]["target"].update(
        namespace="maemusae", app="api", container="api", pod=os.environ.get("HOSTNAME") or None
    )
    return event
