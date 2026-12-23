-- Migration 005: Force Row Level Security (Default Deny via app.current_owner_id)
-- and minimal SQL privileges for app_runtime.

-- Start from zero privileges for PUBLIC and app_runtime on all tables/views.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, app_runtime;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, app_runtime;

-- ============================================================================
-- 1. Enable & Force RLS on every tenant/user-scoped table
--    (public.sujets is the sole public catalog table of approved items only.)
-- ============================================================================

ALTER TABLE public.documents          ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents          FORCE ROW LEVEL SECURITY;

ALTER TABLE public.document_versions  ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.document_versions  FORCE ROW LEVEL SECURITY;

ALTER TABLE public.sujet_drafts       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.sujet_drafts       FORCE ROW LEVEL SECURITY;

ALTER TABLE public.review_decisions   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.review_decisions   FORCE ROW LEVEL SECURITY;

ALTER TABLE public.jobs               ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.jobs               FORCE ROW LEVEL SECURITY;

ALTER TABLE public.job_events         ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.job_events         FORCE ROW LEVEL SECURITY;

ALTER TABLE public.security_audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_audit_log FORCE ROW LEVEL SECURITY;

-- ============================================================================
-- 2. RLS Policies (Default Deny: NULLIF(current_setting('app.current_owner_id', true), '')::uuid)
-- ============================================================================

-- documents
CREATE POLICY documents_runtime_select
    ON public.documents FOR SELECT TO app_runtime
    USING (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY documents_runtime_insert
    ON public.documents FOR INSERT TO app_runtime
    WITH CHECK (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY documents_runtime_update
    ON public.documents FOR UPDATE TO app_runtime
    USING (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid)
    WITH CHECK (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

-- document_versions
CREATE POLICY document_versions_runtime_select
    ON public.document_versions FOR SELECT TO app_runtime
    USING (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY document_versions_runtime_insert
    ON public.document_versions FOR INSERT TO app_runtime
    WITH CHECK (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY document_versions_runtime_update
    ON public.document_versions FOR UPDATE TO app_runtime
    USING (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid)
    WITH CHECK (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

-- sujet_drafts
CREATE POLICY sujet_drafts_runtime_select
    ON public.sujet_drafts FOR SELECT TO app_runtime
    USING (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY sujet_drafts_runtime_insert
    ON public.sujet_drafts FOR INSERT TO app_runtime
    WITH CHECK (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY sujet_drafts_runtime_update
    ON public.sujet_drafts FOR UPDATE TO app_runtime
    USING (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid)
    WITH CHECK (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

-- review_decisions (append-only, scoped to reviewer_id; app_migrator policy strictly for approval trigger)
CREATE POLICY review_decisions_runtime_select
    ON public.review_decisions FOR SELECT TO app_runtime
    USING (reviewer_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY review_decisions_runtime_insert
    ON public.review_decisions FOR INSERT TO app_runtime
    WITH CHECK (reviewer_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY review_decisions_migrator_select
    ON public.review_decisions FOR SELECT TO app_migrator
    USING (true);

-- jobs (app_runtime strictly scoped by owner_id; app_migrator policies strictly for SECURITY DEFINER queue functions)
CREATE POLICY jobs_runtime_select
    ON public.jobs FOR SELECT TO app_runtime
    USING (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY jobs_runtime_insert
    ON public.jobs FOR INSERT TO app_runtime
    WITH CHECK (
        owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid
        AND status = 'queued'
        AND attempt_count = 0
        AND lease_token IS NULL
        AND lease_expires_at IS NULL
    );

CREATE POLICY jobs_runtime_update
    ON public.jobs FOR UPDATE TO app_runtime
    USING (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid)
    WITH CHECK (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY jobs_migrator_select
    ON public.jobs FOR SELECT TO app_migrator
    USING (true);

CREATE POLICY jobs_migrator_update
    ON public.jobs FOR UPDATE TO app_migrator
    USING (true)
    WITH CHECK (true);

-- job_events (append-only)
CREATE POLICY job_events_runtime_select
    ON public.job_events FOR SELECT TO app_runtime
    USING (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY job_events_runtime_insert
    ON public.job_events FOR INSERT TO app_runtime
    WITH CHECK (owner_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

-- security_audit_log (append-only; allow unauthenticated 'deny' rows with actor_id IS NULL)
CREATE POLICY security_audit_log_runtime_select
    ON public.security_audit_log FOR SELECT TO app_runtime
    USING (actor_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid);

CREATE POLICY security_audit_log_runtime_insert
    ON public.security_audit_log FOR INSERT TO app_runtime
    WITH CHECK (
        actor_id = NULLIF(current_setting('app.current_owner_id', true), '')::uuid
        OR (actor_id IS NULL AND decision = 'deny')
    );

-- ============================================================================
-- 3. Minimal SQL Privileges for app_runtime
-- ============================================================================

GRANT SELECT, INSERT ON public.documents TO app_runtime;
GRANT UPDATE (title, source_type, source_url) ON public.documents TO app_runtime;

GRANT SELECT, INSERT ON public.document_versions TO app_runtime;
GRANT UPDATE (storage_tier, storage_key, page_count) ON public.document_versions TO app_runtime;

GRANT SELECT, INSERT ON public.sujet_drafts TO app_runtime;
GRANT UPDATE (status, payload_json, page_number, source_excerpt, confidence_score, updated_at)
    ON public.sujet_drafts TO app_runtime;

GRANT SELECT, INSERT ON public.review_decisions TO app_runtime;

GRANT SELECT, INSERT ON public.sujets TO app_runtime;
GRANT UPDATE (status, withdrawn_at) ON public.sujets TO app_runtime;
GRANT SELECT ON public.public_active_sujets TO app_runtime;

GRANT SELECT, INSERT ON public.jobs TO app_runtime;
GRANT UPDATE (cancel_requested_at) ON public.jobs TO app_runtime;

GRANT SELECT, INSERT ON public.job_events TO app_runtime;

GRANT SELECT, INSERT ON public.security_audit_log TO app_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON public.security_audit_log FROM PUBLIC, app_runtime;
