"""add security incident and audit schema v3 (sec_ prefix)

Revision ID: 2064e371af68
Revises: b7c4e1d9a302
Create Date: 2026-12-02 15:44:49.585960

"""

from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "2064e371af68"
down_revision: str | Sequence[str] | None = "b7c4e1d9a302"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema to WatchNyang security incident schema v3 (sec_ prefix)."""
    op.execute("CREATE SCHEMA IF NOT EXISTS audit")
    op.execute("CREATE SCHEMA IF NOT EXISTS token_vault")

    # ── ENUM 14종 ──────────────────────────────────────────────────────────
    op.execute("CREATE TYPE severity_t AS ENUM ('P1','P2','P3','P4')")
    op.execute(
        "CREATE TYPE incident_status_t AS ENUM ('detected','contained','assessed','recovered','closed')"
    )
    op.execute("CREATE TYPE exposure_t AS ENUM ('none','unknown','confirmed')")
    op.execute("CREATE TYPE timeline_filter_t AS ENUM ('system','report','action')")
    op.execute(
        """
        CREATE TYPE timeline_type_t AS ENUM (
            'system_event',
            'detection',
            'report_initial',
            'report_progress',
            'report_correction',
            'report_final',
            'temp_action',
            'action_approval'
        )
        """
    )
    op.execute("CREATE TYPE tier_t AS ENUM ('T1','T2')")
    op.execute("CREATE TYPE reversibility_t AS ENUM ('R1','R2')")
    op.execute(
        "CREATE TYPE action_state_t AS ENUM ('requested','applied','confirmed','rolled_back','cancelled','expired')"
    )
    op.execute("CREATE TYPE decision_t AS ENUM ('pending','approved','rejected')")
    op.execute(
        "CREATE TYPE decision_mode_t AS ENUM ('human','auto_on_timeout','auto_policy','escalated')"
    )
    op.execute("CREATE TYPE resource_role_t AS ENUM ('affected','evidence','quarantined')")
    op.execute(
        "CREATE TYPE log_category_t AS ENUM ('security','audit','application','infrastructure')"
    )
    op.execute("CREATE TYPE log_level_t AS ENUM ('DEBUG','INFO','WARN','ERROR','FATAL')")
    op.execute("CREATE TYPE log_outcome_t AS ENUM ('success','failure','unknown')")

    # ── 1. public.sec_incident_info ───────────────────────────────────────
    op.execute(
        """
        CREATE TABLE public.sec_incident_info (
            incident_id           text PRIMARY KEY,
            title                 text NOT NULL,
            rule_id               text NOT NULL,
            rule_name             text NOT NULL,
            severity              severity_t NOT NULL,
            severity_changed_from severity_t,
            status                incident_status_t NOT NULL DEFAULT 'detected',
            block_scope           text NOT NULL,
            response_level        text NOT NULL,
            project_id            int REFERENCES public.mms_projects(id),
            owner_id              int REFERENCES public.users(id),
            owner_name            text NOT NULL,
            shared_targets        text,

            detected_at           timestamptz NOT NULL,
            acknowledged_at       timestamptz,
            initial_notified_at   timestamptz,
            notify_sla_minutes    int NOT NULL,
            contained_at          timestamptz,
            assessed_at           timestamptz,
            recovered_at          timestamptz,
            closed_at             timestamptz,

            final_report_written  boolean NOT NULL DEFAULT false,
            final_reviewed_by     int REFERENCES public.users(id),
            final_reviewed_at     timestamptz,
            final_review_result   decision_t,

            detection_event_id    uuid NOT NULL,
            created_at            timestamptz NOT NULL DEFAULT now(),
            updated_at            timestamptz NOT NULL DEFAULT now()
        )
        """
    )
    op.execute(
        "CREATE INDEX idx_sec_incident_info_active ON public.sec_incident_info (severity, status, detected_at DESC)"
    )
    op.execute(
        "CREATE INDEX idx_sec_incident_info_project ON public.sec_incident_info (project_id, detected_at DESC)"
    )
    op.execute(
        "CREATE INDEX idx_sec_incident_info_rule ON public.sec_incident_info (rule_id, detected_at DESC)"
    )

    # ── 2. public.sec_incident_summary ────────────────────────────────────
    op.execute(
        """
        CREATE TABLE public.sec_incident_summary (
            incident_id              text PRIMARY KEY REFERENCES public.sec_incident_info(incident_id),
            current_seq              int NOT NULL DEFAULT 0,
            based_on_at              timestamptz NOT NULL,
            status                   incident_status_t NOT NULL DEFAULT 'detected',
            auto_action_summary      text NOT NULL,
            service_impact           text,
            data_exposure            exposure_t NOT NULL DEFAULT 'unknown',
            data_exposure_detail     text,
            data_exposure_source_tag text,
            affected_subjects        int,
            investigation_scope      text,
            one_line_summary         text,
            auto_fields              text[] NOT NULL DEFAULT '{}',
            updated_by               int REFERENCES public.users(id),
            updated_at               timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    # ── 3. public.sec_action_request ──────────────────────────────────────
    op.execute(
        """
        CREATE TABLE public.sec_action_request (
            id                text PRIMARY KEY,
            incident_id       text NOT NULL REFERENCES public.sec_incident_info(incident_id),
            action_type       text NOT NULL,
            tier              tier_t NOT NULL,
            reversibility     reversibility_t NOT NULL,
            rollback_window_s int,
            target            jsonb NOT NULL,
            reason            text NOT NULL,

            requester_id      int REFERENCES public.users(id),
            reauth_at         timestamptz,
            requested_at      timestamptz NOT NULL DEFAULT now(),

            decision          decision_t NOT NULL DEFAULT 'pending',
            decision_mode     decision_mode_t,
            decided_by        int REFERENCES public.users(id),
            decided_at        timestamptz,
            second_decided_by int REFERENCES public.users(id),
            second_decided_at timestamptz,

            appeal_at         timestamptz,
            appeal_by         int REFERENCES public.users(id),
            appeal_body       text,

            before_state      jsonb,
            rollback_plan     jsonb,

            state             action_state_t NOT NULL DEFAULT 'requested',
            executed_at       timestamptz,
            rollback_deadline timestamptz,
            rolled_back_by    text REFERENCES public.sec_action_request(id),
            reason_code       text,

            CHECK (requester_id IS NULL OR decided_by IS NULL OR requester_id <> decided_by),
            CHECK (second_decided_by IS NULL OR second_decided_by <> decided_by)
        )
        """
    )
    op.execute(
        "CREATE INDEX idx_sec_action_req_incident ON public.sec_action_request (incident_id, requested_at)"
    )
    op.execute(
        "CREATE INDEX idx_sec_action_req_pending ON public.sec_action_request (decision, requested_at) WHERE decision = 'pending'"
    )
    op.execute(
        "CREATE INDEX idx_sec_action_req_rollback ON public.sec_action_request (state, rollback_deadline) WHERE state = 'applied'"
    )

    # ── 4. public.sec_incident_history ────────────────────────────────────
    op.execute(
        """
        CREATE TABLE public.sec_incident_history (
            id                    bigserial PRIMARY KEY,
            incident_id           text NOT NULL REFERENCES public.sec_incident_info(incident_id),
            occurred_at           timestamptz NOT NULL,
            filter_group          timeline_filter_t NOT NULL,
            entry_type            timeline_type_t NOT NULL,
            badge_label           text NOT NULL,
            title                 text NOT NULL,
            actor_id              int REFERENCES public.users(id),
            actor_label           text NOT NULL,
            summary_text          text,

            report_seq            int,
            supersedes_history_id bigint REFERENCES public.sec_incident_history(id),
            status_from           incident_status_t,
            status_to             incident_status_t,
            judgment_changed      boolean NOT NULL DEFAULT false,
            correction_reason     text,
            delivery_channel      text,
            delivered_at          timestamptz,
            prev_hash             char(64),
            hash                  char(64),

            action_request_id     text REFERENCES public.sec_action_request(id),
            audit_event_id        uuid,
            detail_body           jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at            timestamptz NOT NULL DEFAULT now()
        )
        """
    )
    op.execute(
        "CREATE INDEX idx_sec_incident_history_order ON public.sec_incident_history (incident_id, occurred_at ASC, id ASC)"
    )
    op.execute(
        "CREATE INDEX idx_sec_incident_history_filter ON public.sec_incident_history (incident_id, filter_group, occurred_at ASC, id ASC)"
    )

    # ── 5. public.sec_incident_resource ───────────────────────────────────
    op.execute(
        """
        CREATE TABLE public.sec_incident_resource (
            incident_id   text NOT NULL REFERENCES public.sec_incident_info(incident_id),
            resource_type text NOT NULL,
            resource_id   int NOT NULL,
            role          resource_role_t NOT NULL,
            linked_at     timestamptz NOT NULL DEFAULT now(),
            released_at   timestamptz,
            PRIMARY KEY (incident_id, resource_type, resource_id)
        )
        """
    )
    op.execute(
        "CREATE INDEX idx_sec_incident_resource_reverse ON public.sec_incident_resource (resource_type, resource_id)"
    )

    # ── 6. audit.sec_audit_log (월 RANGE 파티션) + audit.sec_audit_chain_head
    op.execute(
        """
        CREATE TABLE audit.sec_audit_log (
            occurred_at   timestamptz NOT NULL,
            seq           bigserial NOT NULL,
            event_id      uuid NOT NULL,
            event_name    text NOT NULL,
            category      log_category_t NOT NULL,
            level         log_level_t NOT NULL,
            outcome       log_outcome_t NOT NULL,
            rule_id       text,
            incident_id   text,
            actor_ref     text,
            ip_ref        text,
            session_ref   text,
            resource_ref  text,
            resource_type text,
            asn           int,
            payload       jsonb NOT NULL,
            prev_hash     char(64),
            hash          char(64) NOT NULL,
            PRIMARY KEY (occurred_at, seq),
            UNIQUE (occurred_at, event_id),
            CHECK (payload->>'category' = category::text),
            CHECK (payload->>'event_name' = event_name)
        ) PARTITION BY RANGE (occurred_at)
        """
    )
    op.execute(
        "CREATE INDEX idx_sec_audit_log_daily ON audit.sec_audit_log (category, occurred_at DESC)"
    )
    op.execute(
        "CREATE INDEX idx_sec_audit_log_ip ON audit.sec_audit_log (ip_ref, event_name, occurred_at DESC)"
    )
    op.execute(
        "CREATE INDEX idx_sec_audit_log_resource ON audit.sec_audit_log (resource_ref, occurred_at)"
    )
    op.execute(
        "CREATE INDEX idx_sec_audit_log_actor ON audit.sec_audit_log (actor_ref, occurred_at DESC)"
    )
    op.execute(
        "CREATE INDEX idx_sec_audit_log_asn ON audit.sec_audit_log (asn, occurred_at DESC) WHERE asn IS NOT NULL"
    )
    op.execute(
        "CREATE INDEX idx_sec_audit_log_rule ON audit.sec_audit_log (rule_id, occurred_at DESC) WHERE rule_id IS NOT NULL"
    )
    op.execute(
        "CREATE INDEX idx_sec_audit_log_incident ON audit.sec_audit_log (incident_id, seq) WHERE incident_id IS NOT NULL"
    )

    # 초기 월 파티션 + DEFAULT 파티션 (파티션 미생성 시 INSERT 실패 방지)
    op.execute(
        """
        CREATE TABLE audit.sec_audit_log_2026_11 PARTITION OF audit.sec_audit_log
            FOR VALUES FROM ('2026-11-01 00:00:00+00') TO ('2026-12-01 00:00:00+00')
        """
    )
    op.execute(
        """
        CREATE TABLE audit.sec_audit_log_2026_12 PARTITION OF audit.sec_audit_log
            FOR VALUES FROM ('2026-12-01 00:00:00+00') TO ('2027-01-01 00:00:00+00')
        """
    )
    op.execute(
        """
        CREATE TABLE audit.sec_audit_log_2027_01 PARTITION OF audit.sec_audit_log
            FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00')
        """
    )
    op.execute(
        "CREATE TABLE audit.sec_audit_log_default PARTITION OF audit.sec_audit_log DEFAULT"
    )

    op.execute(
        """
        CREATE TABLE audit.sec_audit_chain_head (
            id         smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
            last_seq   bigint NOT NULL DEFAULT 0,
            last_hash  char(64) NOT NULL DEFAULT repeat('0', 64),
            updated_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )
    op.execute("INSERT INTO audit.sec_audit_chain_head (id) VALUES (1) ON CONFLICT DO NOTHING")

    # ── 7. token_vault.sec_value_map ──────────────────────────────────────
    op.execute(
        """
        CREATE TABLE token_vault.sec_value_map (
            token            text PRIMARY KEY,
            value_type       text NOT NULL,
            lookup_hmac      bytea NOT NULL,
            ciphertext       bytea NOT NULL,
            hmac_key_version int NOT NULL,
            tenant_id        text NOT NULL,
            first_seen_at    timestamptz NOT NULL DEFAULT now(),
            last_seen_at     timestamptz NOT NULL DEFAULT now(),
            purged_at        timestamptz,
            UNIQUE (tenant_id, value_type, lookup_hmac, hmac_key_version)
        )
        """
    )
    op.execute(
        "CREATE INDEX idx_sec_token_vault_key_ver ON token_vault.sec_value_map (get_byte(ciphertext, 0))"
    )
    op.execute(
        "CREATE INDEX idx_sec_token_vault_seen ON token_vault.sec_value_map (value_type, last_seen_at)"
    )
    op.execute(
        "CREATE INDEX idx_sec_token_vault_purged ON token_vault.sec_value_map (purged_at) WHERE purged_at IS NOT NULL"
    )

    # ── 권한 분리 (운영 DB에 app_rw / vault_svc 롤이 존재할 때만 적용) ────
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_rw') THEN
                REVOKE UPDATE, DELETE, TRUNCATE ON public.sec_incident_history FROM app_rw;
                GRANT USAGE ON SCHEMA audit TO app_rw;
                GRANT SELECT, INSERT ON audit.sec_audit_log TO app_rw;
                REVOKE UPDATE, DELETE, TRUNCATE ON audit.sec_audit_log FROM app_rw;
                GRANT SELECT, UPDATE ON audit.sec_audit_chain_head TO app_rw;
                REVOKE ALL ON SCHEMA token_vault FROM app_rw;
                REVOKE ALL ON token_vault.sec_value_map FROM app_rw;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_svc') THEN
                GRANT USAGE ON SCHEMA token_vault TO vault_svc;
                GRANT SELECT, INSERT, UPDATE (last_seen_at, purged_at) ON token_vault.sec_value_map TO vault_svc;
            END IF;
        END
        $$;
        """
    )


def downgrade() -> None:
    """Downgrade v3 security incident and audit schema (sec_ prefix)."""
    op.execute("DROP TABLE IF EXISTS token_vault.sec_value_map")
    op.execute("DROP TABLE IF EXISTS audit.sec_audit_chain_head")
    op.execute("DROP TABLE IF EXISTS audit.sec_audit_log CASCADE")
    op.execute("DROP TABLE IF EXISTS public.sec_incident_resource")
    op.execute("DROP TABLE IF EXISTS public.sec_incident_history")
    op.execute("DROP TABLE IF EXISTS public.sec_action_request")
    op.execute("DROP TABLE IF EXISTS public.sec_incident_summary")
    op.execute("DROP TABLE IF EXISTS public.sec_incident_info")

    for enum_name in (
        "log_outcome_t",
        "log_level_t",
        "log_category_t",
        "resource_role_t",
        "decision_mode_t",
        "decision_t",
        "action_state_t",
        "reversibility_t",
        "tier_t",
        "timeline_type_t",
        "timeline_filter_t",
        "exposure_t",
        "incident_status_t",
        "severity_t",
    ):
        op.execute(f"DROP TYPE IF EXISTS {enum_name}")

    op.execute("DROP SCHEMA IF EXISTS token_vault")
    op.execute("DROP SCHEMA IF EXISTS audit")
