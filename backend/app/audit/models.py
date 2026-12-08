"""WatchNyang 보안 사건·감사 로그 ORM 모델 (v3 sec_ 스키마 기준)."""

import uuid
from datetime import datetime
from typing import ClassVar

from sqlalchemy import (
    CHAR,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    SmallInteger,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, ENUM, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base

severity_enum = ENUM("P1", "P2", "P3", "P4", name="severity_t", create_type=False)
incident_status_enum = ENUM(
    "detected",
    "contained",
    "assessed",
    "recovered",
    "closed",
    name="incident_status_t",
    create_type=False,
)
exposure_enum = ENUM("none", "unknown", "confirmed", name="exposure_t", create_type=False)
timeline_filter_enum = ENUM(
    "system", "report", "action", name="timeline_filter_t", create_type=False
)
timeline_type_enum = ENUM(
    "system_event",
    "detection",
    "report_initial",
    "report_progress",
    "report_correction",
    "report_final",
    "temp_action",
    "action_approval",
    name="timeline_type_t",
    create_type=False,
)
tier_enum = ENUM("T1", "T2", name="tier_t", create_type=False)
reversibility_enum = ENUM("R1", "R2", name="reversibility_t", create_type=False)
action_state_enum = ENUM(
    "requested",
    "applied",
    "confirmed",
    "rolled_back",
    "cancelled",
    "expired",
    name="action_state_t",
    create_type=False,
)
decision_enum = ENUM("pending", "approved", "rejected", name="decision_t", create_type=False)
decision_mode_enum = ENUM(
    "human",
    "auto_on_timeout",
    "auto_policy",
    "escalated",
    name="decision_mode_t",
    create_type=False,
)
resource_role_enum = ENUM(
    "affected", "evidence", "quarantined", name="resource_role_t", create_type=False
)
log_category_enum = ENUM(
    "security",
    "audit",
    "application",
    "infrastructure",
    name="log_category_t",
    create_type=False,
)
log_level_enum = ENUM("DEBUG", "INFO", "WARN", "ERROR", "FATAL", name="log_level_t", create_type=False)
log_outcome_enum = ENUM("success", "failure", "unknown", name="log_outcome_t", create_type=False)


class IncidentInfo(Base):
    __tablename__ = "sec_incident_info"

    incident_id: Mapped[str] = mapped_column(Text, primary_key=True)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    rule_id: Mapped[str] = mapped_column(Text, nullable=False)
    rule_name: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(severity_enum, nullable=False)
    severity_changed_from: Mapped[str | None] = mapped_column(severity_enum, nullable=True)
    status: Mapped[str] = mapped_column(incident_status_enum, nullable=False, server_default="detected")
    block_scope: Mapped[str] = mapped_column(Text, nullable=False)
    response_level: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("mms_projects.id"), nullable=True)
    owner_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    owner_name: Mapped[str] = mapped_column(Text, nullable=False)
    shared_targets: Mapped[str | None] = mapped_column(Text, nullable=True)

    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    initial_notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    notify_sla_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    contained_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    assessed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recovered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    final_report_written: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    final_reviewed_by: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    final_reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    final_review_result: Mapped[str | None] = mapped_column(decision_enum, nullable=True)

    detection_event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class IncidentSummary(Base):
    __tablename__ = "sec_incident_summary"

    incident_id: Mapped[str] = mapped_column(
        Text, ForeignKey("sec_incident_info.incident_id"), primary_key=True
    )
    current_seq: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    based_on_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(incident_status_enum, nullable=False, server_default="detected")
    auto_action_summary: Mapped[str] = mapped_column(Text, nullable=False)
    service_impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    data_exposure: Mapped[str] = mapped_column(exposure_enum, nullable=False, server_default="unknown")
    data_exposure_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    data_exposure_source_tag: Mapped[str | None] = mapped_column(Text, nullable=True)
    affected_subjects: Mapped[int | None] = mapped_column(Integer, nullable=True)
    investigation_scope: Mapped[str | None] = mapped_column(Text, nullable=True)
    one_line_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    auto_fields: Mapped[list[str]] = mapped_column(ARRAY(Text), nullable=False, default=list)
    updated_by: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class ActionRequest(Base):
    __tablename__ = "sec_action_request"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    incident_id: Mapped[str] = mapped_column(
        Text, ForeignKey("sec_incident_info.incident_id"), nullable=False
    )
    action_type: Mapped[str] = mapped_column(Text, nullable=False)
    tier: Mapped[str] = mapped_column(tier_enum, nullable=False)
    reversibility: Mapped[str] = mapped_column(reversibility_enum, nullable=False)
    rollback_window_s: Mapped[int | None] = mapped_column(Integer, nullable=True)
    target: Mapped[dict] = mapped_column(JSONB, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)

    requester_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    reauth_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())

    decision: Mapped[str] = mapped_column(decision_enum, nullable=False, server_default="pending")
    decision_mode: Mapped[str | None] = mapped_column(decision_mode_enum, nullable=True)
    decided_by: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    second_decided_by: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    second_decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    appeal_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    appeal_by: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    appeal_body: Mapped[str | None] = mapped_column(Text, nullable=True)

    before_state: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    rollback_plan: Mapped[dict | None] = mapped_column(JSONB, nullable=True)

    state: Mapped[str] = mapped_column(action_state_enum, nullable=False, server_default="requested")
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rollback_deadline: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rolled_back_by: Mapped[str | None] = mapped_column(Text, ForeignKey("sec_action_request.id"), nullable=True)
    reason_code: Mapped[str | None] = mapped_column(Text, nullable=True)


class IncidentHistory(Base):
    __tablename__ = "sec_incident_history"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(
        Text, ForeignKey("sec_incident_info.incident_id"), nullable=False
    )
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    filter_group: Mapped[str] = mapped_column(timeline_filter_enum, nullable=False)
    entry_type: Mapped[str] = mapped_column(timeline_type_enum, nullable=False)
    badge_label: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    actor_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    actor_label: Mapped[str] = mapped_column(Text, nullable=False)
    summary_text: Mapped[str | None] = mapped_column(Text, nullable=True)

    report_seq: Mapped[int | None] = mapped_column(Integer, nullable=True)
    supersedes_history_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("sec_incident_history.id"), nullable=True
    )
    status_from: Mapped[str | None] = mapped_column(incident_status_enum, nullable=True)
    status_to: Mapped[str | None] = mapped_column(incident_status_enum, nullable=True)
    judgment_changed: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")
    correction_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    delivery_channel: Mapped[str | None] = mapped_column(Text, nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    prev_hash: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    hash: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)

    action_request_id: Mapped[str | None] = mapped_column(
        Text, ForeignKey("sec_action_request.id"), nullable=True
    )
    audit_event_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    detail_body: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class IncidentResource(Base):
    __tablename__ = "sec_incident_resource"

    incident_id: Mapped[str] = mapped_column(
        Text, ForeignKey("sec_incident_info.incident_id"), primary_key=True
    )
    resource_type: Mapped[str] = mapped_column(Text, primary_key=True)
    resource_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    role: Mapped[str] = mapped_column(resource_role_enum, nullable=False)
    linked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    __tablename__ = "sec_audit_log"
    __table_args__: ClassVar[dict[str, str]] = {"schema": "audit"}

    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), primary_key=True)
    seq: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    event_name: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(log_category_enum, nullable=False)
    level: Mapped[str] = mapped_column(log_level_enum, nullable=False)
    outcome: Mapped[str] = mapped_column(log_outcome_enum, nullable=False)
    rule_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    incident_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    ip_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    session_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    resource_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    resource_type: Mapped[str | None] = mapped_column(Text, nullable=True)
    asn: Mapped[int | None] = mapped_column(Integer, nullable=True)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    prev_hash: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)


class AuditChainHead(Base):
    __tablename__ = "sec_audit_chain_head"
    __table_args__: ClassVar[dict[str, str]] = {"schema": "audit"}

    id: Mapped[int] = mapped_column(SmallInteger, primary_key=True, server_default="1")
    last_seq: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="0")
    last_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class TokenVaultValueMap(Base):
    __tablename__ = "sec_value_map"
    __table_args__: ClassVar[dict[str, str]] = {"schema": "token_vault"}

    token: Mapped[str] = mapped_column(Text, primary_key=True)
    value_type: Mapped[str] = mapped_column(Text, nullable=False)
    lookup_hmac: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    hmac_key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    purged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
