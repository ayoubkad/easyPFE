-- Migration 004: Durable job queue (jobs), ordered SSE events (job_events),
-- and append-only security_audit_log.

CREATE TABLE public.jobs (
    id                  uuid        PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    scope_id            uuid        NOT NULL,
    owner_id            uuid        NOT NULL,
    document_version_id uuid        NOT NULL,
    job_type            text        NOT NULL,
    status              text        NOT NULL DEFAULT 'queued',
    attempt_count       integer     NOT NULL DEFAULT 0,
    max_attempts        integer     NOT NULL DEFAULT 3,
    lease_token         uuid,
    lease_expires_at    timestamptz,
    last_heartbeat_at   timestamptz,
    last_completed_page integer     NOT NULL DEFAULT 0,
    pipeline_version    text        NOT NULL DEFAULT 'v2.1',
    cancel_requested_at timestamptz,
    failure_reason      text,
    created_at          timestamptz NOT NULL DEFAULT pg_catalog.now(),
    updated_at          timestamptz NOT NULL DEFAULT pg_catalog.now(),

    CONSTRAINT chk_jobs_job_type_nonempty
        CHECK (pg_catalog.btrim(job_type) <> ''),
    CONSTRAINT chk_jobs_status
        CHECK (status IN ('queued', 'running', 'completed', 'failed_transient', 'failed_permanent', 'cancelled')),
    CONSTRAINT chk_jobs_attempt_count_nonneg
        CHECK (attempt_count >= 0),
    CONSTRAINT chk_jobs_max_attempts_pos
        CHECK (max_attempts >= 1),
    CONSTRAINT chk_jobs_running_lease
        CHECK (
            (status = 'running' AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)
            OR (status <> 'running' AND lease_token IS NULL)
        ),
    CONSTRAINT chk_jobs_last_completed_page_nonneg
        CHECK (last_completed_page >= 0),
    CONSTRAINT chk_jobs_pipeline_version_nonempty
        CHECK (pg_catalog.btrim(pipeline_version) <> ''),
    CONSTRAINT uq_jobs_id_scope_owner
        UNIQUE (id, scope_id, owner_id),
    CONSTRAINT fk_jobs_document_version
        FOREIGN KEY (document_version_id, scope_id, owner_id)
        REFERENCES public.document_versions (id, scope_id, owner_id)
        ON DELETE RESTRICT
);

-- Dedicated partial index for fast SKIP LOCKED polling.
CREATE INDEX idx_jobs_queued_poll
    ON public.jobs (created_at ASC, id ASC)
    WHERE status = 'queued';

-- Dedicated partial index for fast expired-lease reconciliation.
CREATE INDEX idx_jobs_running_reconcile
    ON public.jobs (lease_expires_at ASC, id ASC)
    WHERE status = 'running';

CREATE INDEX idx_jobs_owner_created
    ON public.jobs (owner_id, created_at DESC);

CREATE TRIGGER trg_jobs_set_updated_at
    BEFORE UPDATE ON public.jobs
    FOR EACH ROW
    EXECUTE FUNCTION public.set_updated_at();


CREATE TABLE public.job_events (
    job_id       uuid        NOT NULL,
    event_id     bigint      NOT NULL,
    scope_id     uuid        NOT NULL,
    owner_id     uuid        NOT NULL,
    event_type   text        NOT NULL,
    payload_json jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT pg_catalog.now(),

    CONSTRAINT pk_job_events
        PRIMARY KEY (job_id, event_id),
    CONSTRAINT chk_job_events_event_id_pos
        CHECK (event_id >= 1),
    CONSTRAINT chk_job_events_event_type_nonempty
        CHECK (pg_catalog.btrim(event_type) <> ''),
    CONSTRAINT chk_job_events_payload_object
        CHECK (pg_catalog.jsonb_typeof(payload_json) = 'object'),
    CONSTRAINT fk_job_events_job
        FOREIGN KEY (job_id, scope_id, owner_id)
        REFERENCES public.jobs (id, scope_id, owner_id)
        ON DELETE RESTRICT
);

CREATE INDEX idx_job_events_owner_job
    ON public.job_events (owner_id, job_id, event_id);


CREATE TABLE public.security_audit_log (
    id             uuid        PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    actor_id       uuid,
    scope_id       uuid,
    purpose        text        NOT NULL,
    provider       text        NOT NULL,
    data_class     text        NOT NULL,
    decision       text        NOT NULL,
    consent_id     uuid,
    policy_version text        NOT NULL,
    reason         text,
    created_at     timestamptz NOT NULL DEFAULT pg_catalog.now(),

    CONSTRAINT chk_security_audit_log_purpose_nonempty
        CHECK (pg_catalog.btrim(purpose) <> ''),
    CONSTRAINT chk_security_audit_log_provider_nonempty
        CHECK (pg_catalog.btrim(provider) <> ''),
    CONSTRAINT chk_security_audit_log_data_class
        CHECK (data_class IN ('public', 'community_pending', 'private')),
    CONSTRAINT chk_security_audit_log_decision
        CHECK (decision IN ('allow', 'deny')),
    CONSTRAINT chk_security_audit_log_policy_version_nonempty
        CHECK (pg_catalog.btrim(policy_version) <> '')
);

CREATE INDEX idx_security_audit_log_actor_created
    ON public.security_audit_log (actor_id, created_at DESC);

CREATE OR REPLACE FUNCTION public.prevent_security_audit_log_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    RAISE EXCEPTION 'security_audit_log is append-only; % is forbidden', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

REVOKE ALL ON FUNCTION public.prevent_security_audit_log_mutation() FROM PUBLIC;

CREATE TRIGGER trg_security_audit_log_no_update_delete
    BEFORE UPDATE OR DELETE ON public.security_audit_log
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_security_audit_log_mutation();

CREATE TRIGGER trg_security_audit_log_no_truncate
    BEFORE TRUNCATE ON public.security_audit_log
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.prevent_security_audit_log_mutation();
