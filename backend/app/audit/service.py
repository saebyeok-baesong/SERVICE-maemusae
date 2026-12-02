"""보안 감사 로그(audit.sec_audit_log) 기록 및 v3 사건 3테이블(sec_*) 초기 적재 서비스."""

import hashlib
import hmac
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.audit.models import (
    AuditChainHead,
    AuditLog,
    IncidentHistory,
    IncidentInfo,
    IncidentResource,
    IncidentSummary,
)
from app.core.config import settings
from app.core.request_context import get_client_ip, get_request_id

audit_logger = logging.getLogger("app.audit")

NOTIFY_SLA_MINUTES: dict[str, int] = {
    "P1": 30,
    "P2": 240,
    "P3": 1440,
    "P4": 1440,
}


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    rule_name: str
    severity: str
    block_scope: str
    response_level: str
    auto_action_summary: str


RULE_CATALOG: dict[str, RuleSpec] = {
    "A-01": RuleSpec(
        rule_id="A-01",
        title="단일 계정 로그인 연속 실패 잠금",
        rule_name="단일 계정 로그인 실패 연속",
        severity="P4",
        block_scope="ACCOUNT",
        response_level="L4",
        auto_action_summary="계정 일시 잠금 (자동 해제)",
    ),
    "A-03": RuleSpec(
        rule_id="A-03",
        title="리프레시 토큰 재사용 감지",
        rule_name="리프레시 토큰 재사용 감지",
        severity="P2",
        block_scope="SESSION",
        response_level="L4",
        auto_action_summary="리프레시 토큰 family 전체 폐기",
    ),
    "Z-01": RuleSpec(
        rule_id="Z-01",
        title="비멤버 타 프로젝트 리소스 접근",
        rule_name="비멤버 타 프로젝트 접근",
        severity="P4",
        block_scope="REQUEST",
        response_level="L0",
        auto_action_summary="404 반환 및 감사 로그 기록",
    ),
}


def hmac_ref(kind: str, raw: str) -> str:
    normalized = raw.strip().lower()
    msg = json.dumps(
        ["audit", settings.audit_tenant_id, kind, normalized], separators=(",", ":")
    ).encode()
    digest = hmac.new(settings.audit_hmac_key.encode(), msg, hashlib.sha256).hexdigest()
    return f"{kind}_v1_{digest}"


def _chain_hash(prev_hash: str | None, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(f"{prev_hash or ''}|{canonical}".encode()).hexdigest()


def record_event(
    db: Session,
    *,
    event_name: str,
    category: str = "security",
    level: str = "INFO",
    outcome: str = "success",
    actor_user_id: int | None = None,
    subject_login_id: str | None = None,
    session_id: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    asn: int | None = None,
    rule_id: str | None = None,
    incident_id: str | None = None,
    error_code: str | None = None,
    detail_meta: dict | None = None,
    commit: bool = True,
) -> AuditLog:
    now = datetime.now(UTC)
    event_uuid = uuid.uuid4()
    event_id_str = str(event_uuid)
    actor_ref = hmac_ref("usr", str(actor_user_id)) if actor_user_id is not None else None
    client_ip = get_client_ip()
    ip_ref = hmac_ref("ip", client_ip) if client_ip else None
    session_ref = hmac_ref("sess", session_id) if session_id else None
    resource_ref = (
        hmac_ref("res", f"{resource_type}:{resource_id}")
        if resource_type and resource_id is not None
        else None
    )

    payload: dict = {
        "schema_version": "1.0",
        "event_id": event_id_str,
        "timestamp": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "tenant_id": settings.audit_tenant_id,
        "service": "watchnyang-api",
        "environment": settings.app_env,
        "source": "application",
        "category": category,
        "event_name": event_name,
        "level": level,
        "outcome": outcome,
        "request_id": get_request_id(),
        "actor": {"ref": actor_ref} if actor_ref else None,
        "privacy": {
            "policy_version": "2.0",
            "key_version": "v1",
            "status": "sanitized",
            "methods": ["field_policy", "hmac"],
        },
    }
    if subject_login_id:
        payload["subject"] = {"login_ref": hmac_ref("login", subject_login_id)}
    if ip_ref:
        payload["ip"] = {"ref": ip_ref}
    if session_ref:
        payload["session"] = {"ref": session_ref}
    if resource_ref:
        payload["resource"] = {"type": resource_type, "ref": resource_ref}
    if rule_id:
        payload["rule_id"] = rule_id
    if incident_id:
        payload["incident_id"] = incident_id
    if error_code:
        payload["error"] = {"code": error_code}
    if detail_meta:
        payload["meta"] = detail_meta

    head = db.execute(
        select(AuditChainHead).where(AuditChainHead.id == 1).with_for_update()
    ).scalar_one()
    next_seq = head.last_seq + 1
    prev_hash = head.last_hash
    cur_hash = _chain_hash(prev_hash, payload)

    row = AuditLog(
        occurred_at=now,
        seq=next_seq,
        event_id=event_uuid,
        event_name=event_name,
        category=category,
        level=level,
        outcome=outcome,
        rule_id=rule_id,
        incident_id=incident_id,
        actor_ref=actor_ref,
        ip_ref=ip_ref,
        session_ref=session_ref,
        resource_ref=resource_ref,
        resource_type=resource_type,
        asn=asn,
        payload=payload,
        prev_hash=prev_hash,
        hash=cur_hash,
    )
    db.add(row)
    head.last_seq = next_seq
    head.last_hash = cur_hash
    head.updated_at = now

    if commit:
        db.commit()
    else:
        db.flush()
    audit_logger.info(event_name, extra={"audit_event": payload})
    return row


def open_incident(
    db: Session,
    *,
    rule_id: str,
    detection_event: AuditLog,
    detection_meta: dict,
    severity: str | None = None,
    project_id: int | None = None,
    owner_name: str = "보안 담당",
    resources: list[tuple[str, int, str]] | None = None,
) -> IncidentInfo:
    spec = RULE_CATALOG.get(
        rule_id,
        RuleSpec(
            rule_id=rule_id,
            title=f"보안 탐지 ({rule_id})",
            rule_name=rule_id,
            severity=severity or "P3",
            block_scope="REQUEST",
            response_level="L3",
            auto_action_summary="자동 차단 및 기록",
        ),
    )
    resolved_severity = severity or spec.severity

    now = datetime.now(UTC)
    prefix = f"INC-{now.strftime('%Y%m%d')}-"
    today_count = db.execute(
        select(func.count())
        .select_from(IncidentInfo)
        .where(IncidentInfo.incident_id.like(f"{prefix}%"))
    ).scalar_one()
    incident_id = f"{prefix}{today_count + 1:02d}"

    info = IncidentInfo(
        incident_id=incident_id,
        title=spec.title,
        rule_id=spec.rule_id,
        rule_name=spec.rule_name,
        severity=resolved_severity,
        status="detected",
        block_scope=spec.block_scope,
        response_level=spec.response_level,
        project_id=project_id,
        owner_name=owner_name,
        detected_at=detection_event.occurred_at,
        notify_sla_minutes=NOTIFY_SLA_MINUTES[resolved_severity],
        detection_event_id=detection_event.event_id,
    )
    summary = IncidentSummary(
        incident_id=incident_id,
        current_seq=0,
        based_on_at=detection_event.occurred_at,
        status="detected",
        auto_action_summary=spec.auto_action_summary,
        data_exposure="unknown",
        auto_fields=["status", "auto_action_summary"],
    )
    history = IncidentHistory(
        incident_id=incident_id,
        occurred_at=detection_event.occurred_at,
        filter_group="system",
        entry_type="detection",
        badge_label="탐지",
        title=f"{spec.rule_id} {spec.title}",
        actor_label="보안 탐지 모듈",
        audit_event_id=detection_event.event_id,
        detail_body={
            "rule_id": spec.rule_id,
            "severity": resolved_severity,
            "block_scope": spec.block_scope,
            "response_level": spec.response_level,
            "auto_action": spec.auto_action_summary,
            **detection_meta,
        },
    )
    db.add(info)
    db.flush()
    db.add(summary)
    db.add(history)

    for res_type, res_id, role in resources or []:
        db.add(
            IncidentResource(
                incident_id=incident_id,
                resource_type=res_type,
                resource_id=res_id,
                role=role,
            )
        )

    record_event(
        db,
        event_name="incident.opened",
        category="security",
        level="WARN",
        outcome="success",
        rule_id=spec.rule_id,
        incident_id=incident_id,
        detail_meta={
            "severity": resolved_severity,
            "detection_event_id": str(detection_event.event_id),
        },
        commit=True,
    )
    return info
