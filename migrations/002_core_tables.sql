-- Migration 002: Core tenant-scoped tables (documents, document_versions, sujet_drafts).

CREATE TABLE public.documents (
    id          uuid        PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    scope_id    uuid        NOT NULL,
    owner_id    uuid        NOT NULL,
    data_class  text        NOT NULL,
    title       text        NOT NULL,
    source_type text        NOT NULL,
    source_url  text,
    created_at  timestamptz NOT NULL DEFAULT pg_catalog.now(),

    CONSTRAINT chk_documents_data_class
        CHECK (data_class IN ('public', 'community_pending', 'private')),
    -- Without a separate scopes/memberships table in P0, private documents bind scope_id to owner_id
    -- to prevent cross-owner existence probing against UNIQUE (scope_id, content_hash).
    CONSTRAINT chk_documents_private_scope_matches_owner
        CHECK (data_class <> 'private' OR scope_id = owner_id),
    CONSTRAINT chk_documents_title_nonempty
        CHECK (pg_catalog.btrim(title) <> ''),
    CONSTRAINT chk_documents_source_type_nonempty
        CHECK (pg_catalog.btrim(source_type) <> ''),
    CONSTRAINT uq_documents_id_scope_owner
        UNIQUE (id, scope_id, owner_id)
);

CREATE INDEX idx_documents_owner_created
    ON public.documents (owner_id, created_at DESC);

CREATE INDEX idx_documents_scope_id
    ON public.documents (scope_id);


CREATE TABLE public.document_versions (
    id             uuid        PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    document_id    uuid        NOT NULL,
    scope_id       uuid        NOT NULL,
    owner_id       uuid        NOT NULL,
    version_number integer     NOT NULL,
    content_hash   text        NOT NULL,
    storage_tier   text        NOT NULL DEFAULT 'quarantine',
    storage_key    text        NOT NULL,
    page_count     integer,
    created_at     timestamptz NOT NULL DEFAULT pg_catalog.now(),

    CONSTRAINT chk_document_versions_version_number
        CHECK (version_number >= 1),
    CONSTRAINT chk_document_versions_content_hash_sha256
        CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_document_versions_storage_tier
        CHECK (storage_tier IN ('quarantine', 'approved')),
    CONSTRAINT chk_document_versions_storage_key_nonempty
        CHECK (pg_catalog.btrim(storage_key) <> ''),
    CONSTRAINT chk_document_versions_page_count
        CHECK (page_count IS NULL OR page_count >= 1),
    -- Scoped uniqueness ONLY: never UNIQUE (content_hash) alone (prevents cross-account existence leak).
    CONSTRAINT uq_document_versions_scope_content_hash
        UNIQUE (scope_id, content_hash),
    CONSTRAINT uq_document_versions_doc_version
        UNIQUE (document_id, version_number),
    CONSTRAINT uq_document_versions_id_scope_owner
        UNIQUE (id, scope_id, owner_id),
    CONSTRAINT fk_document_versions_document
        FOREIGN KEY (document_id, scope_id, owner_id)
        REFERENCES public.documents (id, scope_id, owner_id)
        ON DELETE RESTRICT
);

CREATE INDEX idx_document_versions_owner_created
    ON public.document_versions (owner_id, created_at DESC);


CREATE TABLE public.sujet_drafts (
    id                  uuid           PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
    scope_id            uuid           NOT NULL,
    owner_id            uuid           NOT NULL,
    document_version_id uuid           NOT NULL,
    draft_hash          text           NOT NULL,
    status              text           NOT NULL DEFAULT 'draft',
    payload_json        jsonb          NOT NULL,
    page_number         integer,
    source_excerpt      text,
    confidence_score    numeric(5, 4),
    created_at          timestamptz    NOT NULL DEFAULT pg_catalog.now(),
    updated_at          timestamptz    NOT NULL DEFAULT pg_catalog.now(),

    CONSTRAINT chk_sujet_drafts_draft_hash_sha256
        CHECK (draft_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT chk_sujet_drafts_status
        CHECK (status IN ('draft', 'in_review', 'approved', 'rejected', 'superseded')),
    CONSTRAINT chk_sujet_drafts_payload_object
        CHECK (pg_catalog.jsonb_typeof(payload_json) = 'object'),
    CONSTRAINT chk_sujet_drafts_page_number
        CHECK (page_number IS NULL OR page_number >= 1),
    CONSTRAINT chk_sujet_drafts_confidence_score
        CHECK (confidence_score IS NULL OR (confidence_score >= 0 AND confidence_score <= 1)),
    CONSTRAINT uq_sujet_drafts_scope_version_hash
        UNIQUE (scope_id, document_version_id, draft_hash),
    -- Required target for composite FK from review_decisions(document_version_id, draft_hash).
    -- document_version_id is unique to a single (scope_id, owner_id), so no cross-account leak.
    CONSTRAINT uq_sujet_drafts_version_hash
        UNIQUE (document_version_id, draft_hash),
    CONSTRAINT uq_sujet_drafts_id_version_hash
        UNIQUE (id, document_version_id, draft_hash),
    CONSTRAINT fk_sujet_drafts_document_version
        FOREIGN KEY (document_version_id, scope_id, owner_id)
        REFERENCES public.document_versions (id, scope_id, owner_id)
        ON DELETE RESTRICT
);

CREATE INDEX idx_sujet_drafts_owner_status
    ON public.sujet_drafts (owner_id, status, created_at DESC);

CREATE TRIGGER trg_sujet_drafts_set_updated_at
    BEFORE UPDATE ON public.sujet_drafts
    FOR EACH ROW
    EXECUTE FUNCTION public.set_updated_at();

-- Prevent TOCTOU payload mutation once a draft leaves 'draft' status.
CREATE OR REPLACE FUNCTION public.protect_reviewed_sujet_draft()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF OLD.status <> 'draft' AND (
        NEW.payload_json IS DISTINCT FROM OLD.payload_json
        OR NEW.page_number IS DISTINCT FROM OLD.page_number
        OR NEW.source_excerpt IS DISTINCT FROM OLD.source_excerpt
        OR NEW.confidence_score IS DISTINCT FROM OLD.confidence_score
    ) THEN
        RAISE EXCEPTION 'Cannot modify draft content after status left draft (current status=%)', OLD.status
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.protect_reviewed_sujet_draft() FROM PUBLIC;

CREATE TRIGGER trg_sujet_drafts_protect_reviewed
    BEFORE UPDATE ON public.sujet_drafts
    FOR EACH ROW
    EXECUTE FUNCTION public.protect_reviewed_sujet_draft();
