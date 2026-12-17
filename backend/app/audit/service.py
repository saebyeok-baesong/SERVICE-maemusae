"""보안 감사 로그(audit.sec_audit_log) 기록. 같은 이벤트를 와치냥 통합 API 로도 보냅니다 (보안 사건은 와치냥이 엽니다)."""

import hashlib
import hmac
import json
import logging
import uuid
from datetime import UTC, datetime

from sqlalchemy import event, select
from sqlalchemy.orm import Session

from app.audit.models import AuditChainHead, AuditLog
from app.core import ingest
from app.core.common_event import build_event
from app.core.config import settings
from app.core.request_context import get_client_ip, get_request_id

audit_logger = logging.getLogger("app.audit")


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
    failed_count: int | None = None,
    lock_threshold: int | None = None,
    revoked_count: int | None = None,
    commit: bool = True,
) -> AuditLog:
    now = datetime.now(UTC)
    event_uuid = uuid.uuid4()
    actor_ref = hmac_ref("usr", str(actor_user_id)) if actor_user_id is not None else None
    client_ip = get_client_ip()
    ip_ref = hmac_ref("ip", client_ip) if client_ip else None
    session_ref = hmac_ref("sess", session_id) if session_id else None
    resource_ref = (
        hmac_ref("res", f"{resource_type}:{resource_id}")
        if resource_type and resource_id is not None
        else None
    )

    payload = build_event(
        event_id=str(event_uuid),
        timestamp=now,
        event_name=event_name,
        category=category,
        level=level,
        outcome=outcome,
        request_id=get_request_id(),
        incident_id=incident_id,
        actor_ref=actor_ref,
        error_code=error_code,
        rule_id=rule_id,
        subject_ref=hmac_ref("login", subject_login_id) if subject_login_id else None,
        ip_ref=ip_ref,
        session_ref=session_ref,
        resource_type=resource_type,
        resource_ref=resource_ref,
        failed_count=failed_count,
        lock_threshold=lock_threshold,
        revoked_count=revoked_count,
    )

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
        ingest.sender.send_event(payload)
    else:
        db.flush()
        db.info.setdefault(_UNSENT, []).append(payload)
    audit_logger.info(event_name, extra={"audit_event": payload})
    return row


_UNSENT = "ops_ingest_unsent"


@event.listens_for(Session, "after_commit")
def _send_committed(session: Session) -> None:
    for payload in session.info.pop(_UNSENT, []):
        ingest.sender.send_event(payload)


@event.listens_for(Session, "after_rollback")
def _drop_rolled_back(session: Session) -> None:
    session.info.pop(_UNSENT, None)

