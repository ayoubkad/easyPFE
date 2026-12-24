-- Migration 003: Review approval gate (review_decisions), public approved table (sujets),
-- and public_active_sujets view (touches ONLY public.sujets).

CREATE TABLE public.review_decisions (
    id                  uuid        PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    document_version_id uuid        NOT NULL,
    sujet_draft_id      uuid        NOT NULL,
    draft_hash          text        NOT NULL,
    reviewer_id         uuid        NOT NULL,
    decision            text        NOT NULL,
    reason              text,
    created_at          timestamptz NOT NULL DEFAULT pg_catalog.now(),

    CONSTRAINT chk_review_decisions_draft_hash_sha256
        CHECK (draft_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_review_decisions_decision
        CHECK (decision IN ('approved', 'rejected')),
    -- Explicit composite FK binding decision to sujet_drafts(document_version_id, draft_hash).
    CONSTRAINT fk_review_decisions_version_hash
        FOREIGN KEY (document_version_id, draft_hash)
        REFERENCES public.sujet_drafts (document_version_id, draft_hash)
        ON DELETE RESTRICT,
    -- Ensures sujet_draft_id matches the exact same (document_version_id, draft_hash).
    CONSTRAINT fk_review_decisions_draft_identity
        FOREIGN KEY (sujet_draft_id, document_version_id, draft_hash)
        REFERENCES public.sujet_drafts (id, document_version_id, draft_hash)
        ON DELETE RESTRICT,
    -- Prevents both double approvals and contradictory approved/rejected decisions on the same pair.
    CONSTRAINT uq_review_decisions_version_hash
        UNIQUE (document_version_id, draft_hash)
);

CREATE INDEX idx_review_decisions_reviewer_created
    ON public.review_decisions (reviewer_id, created_at DESC);

CREATE OR REPLACE FUNCTION public.prevent_review_decision_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    RAISE EXCEPTION 'review_decisions is append-only; % is forbidden', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

REVOKE ALL ON FUNCTION public.prevent_review_decision_mutation() FROM PUBLIC;

CREATE TRIGGER trg_review_decisions_immutable
    BEFORE UPDATE OR DELETE ON public.review_decisions
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_review_decision_mutation();


CREATE TABLE public.sujets (
    id                  uuid        PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    document_version_id uuid        NOT NULL,
    approved_draft_hash text        NOT NULL,
    review_decision_id  uuid        NOT NULL,
    status              text        NOT NULL DEFAULT 'active',
    company_name        text        NOT NULL,
    title               text        NOT NULL,
    stack_tags          text[]      NOT NULL DEFAULT '{}'::text[],
    deadline_at         timestamptz,
    deadline_status     text        NOT NULL DEFAULT 'unknown',
    payload_json        jsonb       NOT NULL,
    published_at        timestamptz NOT NULL DEFAULT pg_catalog.now(),
    withdrawn_at        timestamptz,

    CONSTRAINT chk_sujets_approved_draft_hash_sha256
        CHECK (approved_draft_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_sujets_status
        CHECK (status IN ('active', 'withdrawn', 'superseded')),
    CONSTRAINT chk_sujets_company_name_nonempty
        CHECK (pg_catalog.btrim(company_name) <> ''),
    CONSTRAINT chk_sujets_title_nonempty
        CHECK (pg_catalog.btrim(title) <> ''),
    CONSTRAINT chk_sujets_deadline_status
        CHECK (deadline_status IN ('known', 'unknown')),
    CONSTRAINT chk_sujets_deadline_consistency
        CHECK (
            (deadline_status = 'known' AND deadline_at IS NOT NULL)
            OR (deadline_status = 'unknown' AND deadline_at IS NULL)
        ),
    CONSTRAINT chk_sujets_payload_object
        CHECK (pg_catalog.jsonb_typeof(payload_json) = 'object'),
    CONSTRAINT chk_sujets_withdrawn_consistency
        CHECK (
            (status = 'withdrawn' AND withdrawn_at IS NOT NULL)
            OR (status <> 'withdrawn' AND withdrawn_at IS NULL)
        ),
    CONSTRAINT uq_sujets_review_decision
        UNIQUE (review_decision_id),
    CONSTRAINT uq_sujets_version_hash
        UNIQUE (document_version_id, approved_draft_hash),
    CONSTRAINT fk_sujets_review_decision
        FOREIGN KEY (review_decision_id)
        REFERENCES public.review_decisions (id)
        ON DELETE RESTRICT,
    CONSTRAINT fk_sujets_draft_version_hash
        FOREIGN KEY (document_version_id, approved_draft_hash)
        REFERENCES public.sujet_drafts (document_version_id, draft_hash)
        ON DELETE RESTRICT
);

CREATE INDEX idx_sujets_status_published
    ON public.sujets (status, published_at DESC);

-- Strict approval gate trigger (SECURITY DEFINER so RLS on review_decisions never hides mismatches).
CREATE OR REPLACE FUNCTION public.enforce_sujet_approved_decision()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_decision RECORD;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT rd.id, rd.decision, rd.document_version_id, rd.draft_hash
        INTO v_decision
        FROM public.review_decisions AS rd
        WHERE rd.id = NEW.review_decision_id;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'review_decision_id % does not exist', NEW.review_decision_id
                USING ERRCODE = 'check_violation';
        END IF;

        IF v_decision.decision <> 'approved' THEN
            RAISE EXCEPTION 'review_decision_id % is not approved (decision=%)',
                NEW.review_decision_id, v_decision.decision
                USING ERRCODE = 'check_violation';
        END IF;

        IF v_decision.document_version_id IS DISTINCT FROM NEW.document_version_id
           OR v_decision.draft_hash IS DISTINCT FROM NEW.approved_draft_hash THEN
            RAISE EXCEPTION 'review_decision_id % does not match (document_version_id, approved_draft_hash)',
                NEW.review_decision_id
                USING ERRCODE = 'check_violation';
        END IF;

        IF NEW.status = 'withdrawn' AND NEW.withdrawn_at IS NULL THEN
            NEW.withdrawn_at := pg_catalog.now();
        END IF;

        RETURN NEW;
    END IF;

    -- UPDATE: approved content and decision link are immutable; only status / withdrawn_at may change.
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.document_version_id IS DISTINCT FROM OLD.document_version_id
       OR NEW.approved_draft_hash IS DISTINCT FROM OLD.approved_draft_hash
       OR NEW.review_decision_id IS DISTINCT FROM OLD.review_decision_id
       OR NEW.company_name IS DISTINCT FROM OLD.company_name
       OR NEW.title IS DISTINCT FROM OLD.title
       OR NEW.stack_tags IS DISTINCT FROM OLD.stack_tags
       OR NEW.deadline_at IS DISTINCT FROM OLD.deadline_at
       OR NEW.deadline_status IS DISTINCT FROM OLD.deadline_status
       OR NEW.payload_json IS DISTINCT FROM OLD.payload_json
       OR NEW.published_at IS DISTINCT FROM OLD.published_at THEN
        RAISE EXCEPTION 'Approved sujet content and review linkage are immutable'
            USING ERRCODE = 'check_violation';
    END IF;

    IF OLD.status = 'withdrawn' AND NEW.status <> 'withdrawn' THEN
        RAISE EXCEPTION 'Withdrawn sujet cannot transition back to %', NEW.status
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.status = 'withdrawn' AND NEW.withdrawn_at IS NULL THEN
        NEW.withdrawn_at := pg_catalog.now();
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.enforce_sujet_approved_decision() FROM PUBLIC;

CREATE TRIGGER trg_sujets_enforce_approved_decision
    BEFORE INSERT OR UPDATE ON public.sujets
    FOR EACH ROW
    EXECUTE FUNCTION public.enforce_sujet_approved_decision();

-- Public view: touches ONLY public.sujets and exposes ONLY status = 'active'.
CREATE VIEW public.public_active_sujets
WITH (security_invoker = true) AS
SELECT
    s.id,
    s.document_version_id,
    s.approved_draft_hash,
    s.review_decision_id,
    s.status,
    s.company_name,
    s.title,
    s.stack_tags,
    s.deadline_at,
    s.deadline_status,
    s.payload_json,
    s.published_at
FROM public.sujets AS s
WHERE s.status = 'active';
