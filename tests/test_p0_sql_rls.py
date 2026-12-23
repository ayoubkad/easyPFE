"""Integration tests for P0 Step 1: PostgreSQL 16 RLS, approval gate, SKIP LOCKED queue, and audit log.

All behavioral and security assertions connect using the restricted `app_runtime` role.
"""

from __future__ import annotations

import hashlib
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

import psycopg
from psycopg import errors
import pytest

from tests.conftest import insert_document_and_version, insert_draft, set_owner_local


def sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


# ============================================================================
# 0. Structural, role, RLS, index, and function-hardening invariants
# ============================================================================


def test_roles_least_privilege_and_rls_forced(runtime_conn: psycopg.Connection) -> None:
    with runtime_conn.transaction():
        current_user = runtime_conn.execute("SELECT current_user").fetchone()[0]
        assert current_user == "app_runtime"

        roles = runtime_conn.execute(
            """
            SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
            FROM pg_catalog.pg_roles
            WHERE rolname IN ('app_migrator', 'app_runtime')
            ORDER BY rolname
            """
        ).fetchall()
        assert roles == [
            ("app_migrator", False, False, False, False, False),
            ("app_runtime", False, False, False, False, False),
        ]

        scoped_tables = {
            "documents",
            "document_versions",
            "sujet_drafts",
            "review_decisions",
            "jobs",
            "job_events",
            "security_audit_log",
        }
        rls_rows = runtime_conn.execute(
            """
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relname = ANY(%s)
            """,
            (list(scoped_tables),),
        ).fetchall()
        assert len(rls_rows) == len(scoped_tables)
        for relname, enabled, forced in rls_rows:
            assert enabled is True, f"{relname} missing ENABLE ROW LEVEL SECURITY"
            assert forced is True, f"{relname} missing FORCE ROW LEVEL SECURITY"


def test_schema_contracts_indexes_and_security_definer_hardening(
    runtime_conn: psycopg.Connection,
) -> None:
    with runtime_conn.transaction():
        # Exact columns for jobs (v2.1 §3.3).
        job_cols = [
            r[0]
            for r in runtime_conn.execute(
                """
                SELECT column_name
                FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'jobs'
                ORDER BY ordinal_position
                """
            ).fetchall()
        ]
        assert job_cols == [
            "id",
            "scope_id",
            "owner_id",
            "document_version_id",
            "job_type",
            "status",
            "attempt_count",
            "max_attempts",
            "lease_token",
            "lease_expires_at",
            "last_heartbeat_at",
            "last_completed_page",
            "pipeline_version",
            "cancel_requested_at",
            "failure_reason",
            "created_at",
            "updated_at",
        ]

        # Partial indexes on jobs.
        idx_defs = dict(
            runtime_conn.execute(
                """
                SELECT indexname, indexdef
                FROM pg_catalog.pg_indexes
                WHERE schemaname = 'public' AND tablename = 'jobs'
                """
            ).fetchall()
        )
        assert "WHERE (status = 'queued'::text)" in idx_defs["idx_jobs_queued_poll"]
        assert "WHERE (status = 'running'::text)" in idx_defs["idx_jobs_running_reconcile"]

        # document_versions must NOT have a global UNIQUE (content_hash).
        unique_defs = [
            r[0]
            for r in runtime_conn.execute(
                """
                SELECT pg_catalog.pg_get_constraintdef(con.oid)
                FROM pg_catalog.pg_constraint con
                JOIN pg_catalog.pg_class rel ON rel.oid = con.conrelid
                JOIN pg_catalog.pg_namespace nsp ON nsp.oid = rel.relnamespace
                WHERE nsp.nspname = 'public'
                  AND rel.relname = 'document_versions'
                  AND con.contype = 'u'
                """
            ).fetchall()
        ]
        assert "UNIQUE (scope_id, content_hash)" in unique_defs
        assert "UNIQUE (content_hash)" not in unique_defs

        # public_active_sujets view must only touch public.sujets.
        view_def = runtime_conn.execute(
            "SELECT pg_catalog.pg_get_viewdef('public.public_active_sujets'::regclass, true)"
        ).fetchone()[0]
        for forbidden_table in (
            "documents",
            "document_versions",
            "sujet_drafts",
            "review_decisions",
            "jobs",
            "job_events",
            "security_audit_log",
        ):
            assert forbidden_table not in view_def

        # Hardened SECURITY DEFINER queue functions.
        expected_funcs = {
            "claim_next_job": "integer",
            "renew_job_lease": "uuid, uuid, integer",
            "advance_job_page": "uuid, uuid, integer",
            "reconcile_expired_leases": "",
        }
        for fname, arg_sig in expected_funcs.items():
            row = runtime_conn.execute(
                """
                SELECT p.prosecdef, p.proconfig,
                       pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE'),
                       pg_catalog.has_function_privilege('app_runtime', p.oid, 'EXECUTE')
                FROM pg_catalog.pg_proc p
                JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname = 'public'
                  AND p.proname = %s
                  AND pg_catalog.pg_get_function_identity_arguments(p.oid) = %s
                """,
                (fname, f"p_lease_seconds {arg_sig}" if fname == "claim_next_job"
                 else ("p_job_id uuid, p_lease_token uuid, p_lease_seconds integer" if fname == "renew_job_lease"
                       else ("p_job_id uuid, p_lease_token uuid, p_page integer" if fname == "advance_job_page"
                             else ""))),
            ).fetchone()
            assert row is not None, f"Function {fname} not found"
            prosecdef, proconfig, public_exec, runtime_exec = row
            assert prosecdef is True
            assert proconfig == ["search_path=pg_catalog, public"]
            assert public_exec is False
            assert runtime_exec is True


# ============================================================================
# 1. Default Deny when app.current_owner_id is unset or empty
# ============================================================================


def test_default_deny_without_owner_context(runtime_conn: psycopg.Connection) -> None:
    owner_a = uuid.uuid4()
    shared_hash = sha256_hex(f"default-deny-{uuid.uuid4()}")
    draft_hash = sha256_hex(f"default-deny-draft-{uuid.uuid4()}")

    with runtime_conn.transaction():
        set_owner_local(runtime_conn, owner_a)
        _, ver_id = insert_document_and_version(runtime_conn, owner_id=owner_a, content_hash=shared_hash)
        draft_id = insert_draft(runtime_conn, owner_id=owner_a, document_version_id=ver_id, draft_hash=draft_hash)
        job_id = runtime_conn.execute(
            """
            INSERT INTO public.jobs (scope_id, owner_id, document_version_id, job_type)
            VALUES (%s, %s, %s, 'extract_sujets')
            RETURNING id
            """,
            (owner_a, owner_a, ver_id),
        ).fetchone()[0]
        runtime_conn.execute(
            """
            INSERT INTO public.job_events (job_id, event_id, scope_id, owner_id, event_type, payload_json)
            VALUES (%s, 1, %s, %s, 'queued', '{}'::jsonb)
            """,
            (job_id, owner_a, owner_a),
        )
        runtime_conn.execute(
            """
            INSERT INTO public.review_decisions (document_version_id, sujet_draft_id, draft_hash, reviewer_id, decision)
            VALUES (%s, %s, %s, %s, 'rejected')
            """,
            (ver_id, draft_id, draft_hash, owner_a),
        )
        runtime_conn.execute(
            """
            INSERT INTO public.security_audit_log
                (actor_id, scope_id, purpose, provider, data_class, decision, policy_version, reason)
            VALUES (%s, %s, 'extract', 'internal', 'private', 'allow', 'v2.1', 'unit_test')
            """,
            (owner_a, owner_a),
        )

    # Without SET LOCAL (and again with empty string ''), every scoped table returns 0 rows.
    for setting_value in (None, ""):
        with runtime_conn.transaction():
            if setting_value is not None:
                runtime_conn.execute(
                    "SELECT pg_catalog.set_config('app.current_owner_id', %s, true)",
                    (setting_value,),
                )
            for table in (
                "documents",
                "document_versions",
                "sujet_drafts",
                "review_decisions",
                "jobs",
                "job_events",
                "security_audit_log",
            ):
                count = runtime_conn.execute(f"SELECT count(*) FROM public.{table}").fetchone()[0]
                assert count == 0, f"Expected 0 rows from {table} for setting={setting_value!r}, got {count}"

    # Unauthorized INSERTs without app.current_owner_id must fail with InsufficientPrivilege (RLS).
    with pytest.raises(errors.InsufficientPrivilege):
        with runtime_conn.transaction():
            runtime_conn.execute(
                """
                INSERT INTO public.documents (scope_id, owner_id, data_class, title, source_type)
                VALUES (%s, %s, 'private', 'Unauth Doc', 'pdf_upload')
                """,
                (owner_a, owner_a),
            )

    with pytest.raises(errors.InsufficientPrivilege):
        with runtime_conn.transaction():
            runtime_conn.execute(
                """
                INSERT INTO public.jobs (scope_id, owner_id, document_version_id, job_type)
                VALUES (%s, %s, %s, 'extract_sujets')
                """,
                (owner_a, owner_a, ver_id),
            )

    with pytest.raises(errors.InsufficientPrivilege):
        with runtime_conn.transaction():
            runtime_conn.execute(
                """
                INSERT INTO public.job_events (job_id, event_id, scope_id, owner_id, event_type)
                VALUES (%s, 2, %s, %s, 'spoof')
                """,
                (job_id, owner_a, owner_a),
            )

    with pytest.raises(errors.InsufficientPrivilege):
        with runtime_conn.transaction():
            runtime_conn.execute(
                """
                INSERT INTO public.security_audit_log
                    (actor_id, scope_id, purpose, provider, data_class, decision, policy_version)
                VALUES (%s, %s, 'extract', 'internal', 'private', 'allow', 'v2.1')
                """,
                (owner_a, owner_a),
            )


# ============================================================================
# 2. Two-account isolation + scoped content_hash + pooled reuse (Gate #3)
# ============================================================================


def test_two_account_isolation_same_content_hash_and_pool_reuse(
    runtime_conn: psycopg.Connection,
) -> None:
    owner_a = uuid.uuid4()
    owner_b = uuid.uuid4()
    identical_hash = sha256_hex(f"same-pdf-bytes-{uuid.uuid4()}")
    draft_hash_a = sha256_hex(f"draft-a-{uuid.uuid4()}")
    draft_hash_b = sha256_hex(f"draft-b-{uuid.uuid4()}")

    # Account A inserts private doc + version + draft + job + event.
    with runtime_conn.transaction():
        backend_pid = runtime_conn.execute("SELECT pg_catalog.pg_backend_pid()").fetchone()[0]
        set_owner_local(runtime_conn, owner_a)
        doc_a, ver_a = insert_document_and_version(
            runtime_conn, owner_id=owner_a, content_hash=identical_hash, title="Doc A"
        )
        insert_draft(runtime_conn, owner_id=owner_a, document_version_id=ver_a, draft_hash=draft_hash_a)
        job_a = runtime_conn.execute(
            """
            INSERT INTO public.jobs (scope_id, owner_id, document_version_id, job_type)
            VALUES (%s, %s, %s, 'extract_sujets')
            RETURNING id
            """,
            (owner_a, owner_a, ver_a),
        ).fetchone()[0]
        runtime_conn.execute(
            """
            INSERT INTO public.job_events (job_id, event_id, scope_id, owner_id, event_type, payload_json)
            VALUES (%s, 1, %s, %s, 'queued', '{"page": 0}'::jsonb)
            """,
            (job_a, owner_a, owner_a),
        )

        # Duplicate content_hash inside the SAME scope MUST fail.
        with pytest.raises(errors.UniqueViolation):
            with runtime_conn.transaction():
                insert_document_and_version(
                    runtime_conn, owner_id=owner_a, content_hash=identical_hash, title="Doc A dup"
                )

    # Pooled connection reuse: next transaction on SAME connection WITHOUT SET LOCAL sees 0 rows.
    with runtime_conn.transaction():
        assert runtime_conn.execute("SELECT pg_catalog.pg_backend_pid()").fetchone()[0] == backend_pid
        ctx = runtime_conn.execute(
            "SELECT NULLIF(pg_catalog.current_setting('app.current_owner_id', true), '')"
        ).fetchone()[0]
        assert ctx is None
        for table in ("documents", "document_versions", "sujet_drafts", "jobs", "job_events"):
            assert runtime_conn.execute(f"SELECT count(*) FROM public.{table}").fetchone()[0] == 0

    # Account B on SAME connection inserts private doc with IDENTICAL content_hash -> MUST succeed.
    with runtime_conn.transaction():
        assert runtime_conn.execute("SELECT pg_catalog.pg_backend_pid()").fetchone()[0] == backend_pid
        set_owner_local(runtime_conn, owner_b)

        # Private doc with mismatched scope_id != owner_id is blocked.
        with pytest.raises(errors.CheckViolation):
            with runtime_conn.transaction():
                insert_document_and_version(
                    runtime_conn,
                    owner_id=owner_b,
                    scope_id=owner_a,
                    content_hash=identical_hash,
                    title="Cross-scope probe",
                )

        doc_b, ver_b = insert_document_and_version(
            runtime_conn, owner_id=owner_b, content_hash=identical_hash, title="Doc B"
        )
        insert_draft(runtime_conn, owner_id=owner_b, document_version_id=ver_b, draft_hash=draft_hash_b)
        job_b = runtime_conn.execute(
            """
            INSERT INTO public.jobs (scope_id, owner_id, document_version_id, job_type)
            VALUES (%s, %s, %s, 'extract_sujets')
            RETURNING id
            """,
            (owner_b, owner_b, ver_b),
        ).fetchone()[0]
        runtime_conn.execute(
            """
            INSERT INTO public.job_events (job_id, event_id, scope_id, owner_id, event_type, payload_json)
            VALUES (%s, 1, %s, %s, 'queued', '{"page": 0}'::jsonb)
            """,
            (job_b, owner_b, owner_b),
        )

        # Account B MUST see only B's rows and zero rows belonging to A.
        assert [r[0] for r in runtime_conn.execute("SELECT id FROM public.documents").fetchall()] == [doc_b]
        assert [r[0] for r in runtime_conn.execute("SELECT id FROM public.document_versions").fetchall()] == [ver_b]
        assert runtime_conn.execute(
            "SELECT count(*) FROM public.sujet_drafts WHERE owner_id = %s", (owner_a,)
        ).fetchone()[0] == 0
        assert [r[0] for r in runtime_conn.execute("SELECT id FROM public.jobs").fetchall()] == [job_b]
        assert [r[0] for r in runtime_conn.execute("SELECT job_id FROM public.job_events").fetchall()] == [job_b]

        # Account B cannot update Account A's document or spoof owner_id = A.
        updated = runtime_conn.execute(
            "UPDATE public.documents SET title = 'Tampered' WHERE id = %s", (doc_a,)
        ).rowcount
        assert updated == 0

        with pytest.raises(errors.InsufficientPrivilege):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    """
                    INSERT INTO public.documents (scope_id, owner_id, data_class, title, source_type)
                    VALUES (%s, %s, 'private', 'Spoof A', 'pdf_upload')
                    """,
                    (owner_a, owner_a),
                )

    # Pooled connection reuse after ROLLBACK: SET LOCAL for A must not leak into next transaction.
    with pytest.raises(RuntimeError):
        with runtime_conn.transaction():
            set_owner_local(runtime_conn, owner_a)
            assert runtime_conn.execute("SELECT count(*) FROM public.documents").fetchone()[0] == 1
            raise RuntimeError("force rollback")

    with runtime_conn.transaction():
        assert runtime_conn.execute("SELECT pg_catalog.pg_backend_pid()").fetchone()[0] == backend_pid
        assert runtime_conn.execute("SELECT count(*) FROM public.documents").fetchone()[0] == 0


# ============================================================================
# 3. Approval gate, TOCTOU protection, and immutability (Gate #4)
# ============================================================================


def test_approval_gate_toctou_and_withdrawal(runtime_conn: psycopg.Connection) -> None:
    owner_a = uuid.uuid4()
    reviewer = uuid.uuid4()
    hash_v1_a = sha256_hex(f"draft-v1-a-{uuid.uuid4()}")
    hash_v1_b = sha256_hex(f"draft-v1-b-{uuid.uuid4()}")
    hash_v2_a = sha256_hex(f"draft-v2-a-{uuid.uuid4()}")

    with runtime_conn.transaction():
        set_owner_local(runtime_conn, owner_a)
        doc_id, ver_1 = insert_document_and_version(
            runtime_conn, owner_id=owner_a, content_hash=sha256_hex(f"doc1-{uuid.uuid4()}"), version_number=1
        )
        ver_2 = runtime_conn.execute(
            """
            INSERT INTO public.document_versions
                (document_id, scope_id, owner_id, version_number, content_hash, storage_tier, storage_key, page_count)
            VALUES (%s, %s, %s, 2, %s, 'quarantine', %s, 2)
            RETURNING id
            """,
            (doc_id, owner_a, owner_a, sha256_hex(f"doc2-{uuid.uuid4()}"), f"quarantine/{owner_a}/{doc_id}/v2.pdf"),
        ).fetchone()[0]
        draft_1a = insert_draft(
            runtime_conn, owner_id=owner_a, document_version_id=ver_1, draft_hash=hash_v1_a, status="in_review"
        )
        draft_1b = insert_draft(
            runtime_conn, owner_id=owner_a, document_version_id=ver_1, draft_hash=hash_v1_b, status="in_review"
        )
        insert_draft(
            runtime_conn, owner_id=owner_a, document_version_id=ver_2, draft_hash=hash_v2_a, status="in_review"
        )

        # Draft content is immutable once status leaves 'draft'.
        with pytest.raises(errors.CheckViolation):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    "UPDATE public.sujet_drafts SET payload_json = '{\"title\": \"tampered\"}'::jsonb WHERE id = %s",
                    (draft_1a,),
                )

    # Inserting into sujets without a real review_decision MUST fail.
    with pytest.raises((errors.ForeignKeyViolation, errors.CheckViolation)):
        with runtime_conn.transaction():
            runtime_conn.execute(
                """
                INSERT INTO public.sujets
                    (document_version_id, approved_draft_hash, review_decision_id, company_name, title, payload_json)
                VALUES (%s, %s, %s, 'Acme', 'Unreviewed', '{}'::jsonb)
                """,
                (ver_1, hash_v1_a, uuid.uuid4()),
            )

    with runtime_conn.transaction():
        set_owner_local(runtime_conn, reviewer)
        # Reject (ver_1, hash_v1_b) and approve (ver_1, hash_v1_a).
        rejected_id = runtime_conn.execute(
            """
            INSERT INTO public.review_decisions
                (document_version_id, sujet_draft_id, draft_hash, reviewer_id, decision, reason)
            VALUES (%s, %s, %s, %s, 'rejected', 'Incomplete scope')
            RETURNING id
            """,
            (ver_1, draft_1b, hash_v1_b, reviewer),
        ).fetchone()[0]
        approved_id = runtime_conn.execute(
            """
            INSERT INTO public.review_decisions
                (document_version_id, sujet_draft_id, draft_hash, reviewer_id, decision, reason)
            VALUES (%s, %s, %s, %s, 'approved', 'Verified against PDF page 1')
            RETURNING id
            """,
            (ver_1, draft_1a, hash_v1_a, reviewer),
        ).fetchone()[0]

        # Double approval or contradictory decision on (ver_1, hash_v1_a) MUST fail.
        with pytest.raises(errors.UniqueViolation):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    """
                    INSERT INTO public.review_decisions
                        (document_version_id, sujet_draft_id, draft_hash, reviewer_id, decision, reason)
                    VALUES (%s, %s, %s, %s, 'approved', 'Duplicate approval')
                    """,
                    (ver_1, draft_1a, hash_v1_a, reviewer),
                )

        with pytest.raises(errors.UniqueViolation):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    """
                    INSERT INTO public.review_decisions
                        (document_version_id, sujet_draft_id, draft_hash, reviewer_id, decision, reason)
                    VALUES (%s, %s, %s, %s, 'rejected', 'Contradictory rejection')
                    """,
                    (ver_1, draft_1a, hash_v1_a, reviewer),
                )

        # Mismatched sujet_draft_id for an undecided pair (ver_2, hash_v2_a) is rejected by composite FK.
        with pytest.raises(errors.ForeignKeyViolation):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    """
                    INSERT INTO public.review_decisions
                        (document_version_id, sujet_draft_id, draft_hash, reviewer_id, decision)
                    VALUES (%s, %s, %s, %s, 'approved')
                    """,
                    (ver_2, draft_1b, hash_v2_a, reviewer),
                )

        # review_decisions is append-only (UPDATE and DELETE denied).
        with pytest.raises(errors.InsufficientPrivilege):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    "UPDATE public.review_decisions SET decision = 'rejected' WHERE id = %s",
                    (approved_id,),
                )
        with pytest.raises(errors.InsufficientPrivilege):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    "DELETE FROM public.review_decisions WHERE id = %s",
                    (approved_id,),
                )

    # Rejected review_decision MUST NOT allow publishing.
    with pytest.raises(errors.CheckViolation):
        with runtime_conn.transaction():
            runtime_conn.execute(
                """
                INSERT INTO public.sujets
                    (document_version_id, approved_draft_hash, review_decision_id, company_name, title, payload_json)
                VALUES (%s, %s, %s, 'Acme', 'Rejected Draft', '{}'::jsonb)
                """,
                (ver_1, hash_v1_b, rejected_id),
            )

    # TOCTOU: approved decision for (ver_1, hash_v1_a) MUST NOT publish (ver_1, hash_v1_b).
    with pytest.raises(errors.CheckViolation):
        with runtime_conn.transaction():
            runtime_conn.execute(
                """
                INSERT INTO public.sujets
                    (document_version_id, approved_draft_hash, review_decision_id, company_name, title, payload_json)
                VALUES (%s, %s, %s, 'Acme', 'Swapped Hash', '{}'::jsonb)
                """,
                (ver_1, hash_v1_b, approved_id),
            )

    # TOCTOU: approved decision for (ver_1, hash_v1_a) MUST NOT publish (ver_2, hash_v2_a).
    with pytest.raises(errors.CheckViolation):
        with runtime_conn.transaction():
            runtime_conn.execute(
                """
                INSERT INTO public.sujets
                    (document_version_id, approved_draft_hash, review_decision_id, company_name, title, payload_json)
                VALUES (%s, %s, %s, 'Acme', 'Swapped Version', '{}'::jsonb)
                """,
                (ver_2, hash_v2_a, approved_id),
            )

    # Valid publication succeeds and is immediately visible via public_active_sujets WITHOUT owner context.
    with runtime_conn.transaction():
        sujet_id = runtime_conn.execute(
            """
            INSERT INTO public.sujets
                (document_version_id, approved_draft_hash, review_decision_id,
                 company_name, title, stack_tags, deadline_status, payload_json)
            VALUES (%s, %s, %s, 'Acme', 'Plateforme RAG', ARRAY['Python', 'PostgreSQL'], 'unknown',
                    '{"title": "Plateforme RAG"}'::jsonb)
            RETURNING id
            """,
            (ver_1, hash_v1_a, approved_id),
        ).fetchone()[0]

    with runtime_conn.transaction():
        active_ids = [
            r[0]
            for r in runtime_conn.execute(
                "SELECT id FROM public.public_active_sujets WHERE id = %s", (sujet_id,)
            ).fetchall()
        ]
        assert active_ids == [sujet_id]

        # Approved sujet payload cannot be tampered with by app_runtime.
        with pytest.raises(errors.InsufficientPrivilege):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    "UPDATE public.sujets SET title = 'Hacked' WHERE id = %s", (sujet_id,)
                )

        # Withdrawing removes the sujet immediately from public_active_sujets.
        runtime_conn.execute("UPDATE public.sujets SET status = 'withdrawn' WHERE id = %s", (sujet_id,))
        withdrawn_at = runtime_conn.execute(
            "SELECT withdrawn_at FROM public.sujets WHERE id = %s", (sujet_id,)
        ).fetchone()[0]
        assert withdrawn_at is not None
        assert (
            runtime_conn.execute(
                "SELECT count(*) FROM public.public_active_sujets WHERE id = %s", (sujet_id,)
            ).fetchone()[0]
            == 0
        )

        # Withdrawn sujet cannot be resurrected back to 'active'.
        with pytest.raises(errors.CheckViolation):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    "UPDATE public.sujets SET status = 'active', withdrawn_at = NULL WHERE id = %s",
                    (sujet_id,),
                )


# ============================================================================
# 4. Concurrent SKIP LOCKED, fencing token, and lease reconciler (Gate #5 base)
# ============================================================================


def test_skip_locked_parallel_claim_and_fencing_lifecycle(
    runtime_dsn: str,
    runtime_conn: psycopg.Connection,
    migrator_conn: psycopg.Connection,
    cancel_active_jobs: None,
) -> None:
    owner_a = uuid.uuid4()
    with runtime_conn.transaction():
        set_owner_local(runtime_conn, owner_a)
        _, ver_id = insert_document_and_version(
            runtime_conn, owner_id=owner_a, content_hash=sha256_hex(f"queue-doc-{uuid.uuid4()}")
        )
        job_id = runtime_conn.execute(
            """
            INSERT INTO public.jobs (scope_id, owner_id, document_version_id, job_type, max_attempts)
            VALUES (%s, %s, %s, 'extract_sujets', 2)
            RETURNING id
            """,
            (owner_a, owner_a, ver_id),
        ).fetchone()[0]

        # app_runtime cannot bypass queue functions to mutate lease_token or status directly.
        with pytest.raises(errors.InsufficientPrivilege):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    "UPDATE public.jobs SET lease_token = %s WHERE id = %s",
                    (uuid.uuid4(), job_id),
                )

    # Two independent app_runtime connections race to claim the single queued job.
    barrier = threading.Barrier(2)

    def _claim_worker() -> tuple | None:
        with psycopg.connect(runtime_dsn, autocommit=False) as conn:
            barrier.wait(timeout=5)
            with conn.transaction():
                return conn.execute("SELECT * FROM public.claim_next_job(90)").fetchone()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_claim_worker)
        f2 = pool.submit(_claim_worker)
        results = [f1.result(), f2.result()]

    claimed = [r for r in results if r is not None]
    empty = [r for r in results if r is None]
    assert len(claimed) == 1
    assert len(empty) == 1

    c_job_id, c_scope_id, c_owner_id, c_ver_id, token_1, last_page = claimed[0]
    assert (c_job_id, c_scope_id, c_owner_id, c_ver_id, last_page) == (
        job_id,
        owner_a,
        owner_a,
        ver_id,
        0,
    )
    assert isinstance(token_1, uuid.UUID)

    # Valid lease renewal and strict monotonic page advancement.
    with runtime_conn.transaction():
        assert runtime_conn.execute(
            "SELECT public.renew_job_lease(%s, %s, 90)", (job_id, token_1)
        ).fetchone()[0] is True
        assert runtime_conn.execute(
            "SELECT public.renew_job_lease(%s, %s, 90)", (job_id, uuid.uuid4())
        ).fetchone()[0] is False
        assert runtime_conn.execute(
            "SELECT public.advance_job_page(%s, %s, 1)", (job_id, token_1)
        ).fetchone()[0] is True
        assert runtime_conn.execute(
            "SELECT public.advance_job_page(%s, %s, 2)", (job_id, token_1)
        ).fetchone()[0] is True
        # Duplicate and regressive page updates MUST fail.
        assert runtime_conn.execute(
            "SELECT public.advance_job_page(%s, %s, 2)", (job_id, token_1)
        ).fetchone()[0] is False
        assert runtime_conn.execute(
            "SELECT public.advance_job_page(%s, %s, 1)", (job_id, token_1)
        ).fetchone()[0] is False

    # Simulate lease expiration #1 via migrator connection.
    with migrator_conn.transaction():
        migrator_conn.execute(
            "UPDATE public.jobs SET lease_expires_at = pg_catalog.now() - interval '5 seconds' WHERE id = %s",
            (job_id,),
        )

    # Reconcile #1: attempt_count 0 -> 1 (< max_attempts=2) => re-queued, lease_token cleared.
    with runtime_conn.transaction():
        assert runtime_conn.execute("SELECT public.reconcile_expired_leases()").fetchone()[0] == 1
        assert runtime_conn.execute(
            "SELECT public.renew_job_lease(%s, %s, 90)", (job_id, token_1)
        ).fetchone()[0] is False
        assert runtime_conn.execute(
            "SELECT public.advance_job_page(%s, %s, 3)", (job_id, token_1)
        ).fetchone()[0] is False

        set_owner_local(runtime_conn, owner_a)
        state_1 = runtime_conn.execute(
            "SELECT status, attempt_count, lease_token, last_completed_page FROM public.jobs WHERE id = %s",
            (job_id,),
        ).fetchone()
        assert state_1 == ("queued", 1, None, 2)

    # Claim #2 receives a NEW fencing token and resumes from last_completed_page = 2.
    with runtime_conn.transaction():
        claim_2 = runtime_conn.execute("SELECT * FROM public.claim_next_job(90)").fetchone()
        assert claim_2 is not None
        assert claim_2[0] == job_id
        token_2 = claim_2[4]
        assert token_2 != token_1
        assert claim_2[5] == 2

        # Stale token_1 MUST be rejected while token_2 holds the lease.
        assert runtime_conn.execute(
            "SELECT public.renew_job_lease(%s, %s, 90)", (job_id, token_1)
        ).fetchone()[0] is False
        assert runtime_conn.execute(
            "SELECT public.advance_job_page(%s, %s, 3)", (job_id, token_1)
        ).fetchone()[0] is False
        # Active token_2 succeeds.
        assert runtime_conn.execute(
            "SELECT public.advance_job_page(%s, %s, 3)", (job_id, token_2)
        ).fetchone()[0] is True

    # Simulate lease expiration #2 via migrator connection.
    with migrator_conn.transaction():
        migrator_conn.execute(
            "UPDATE public.jobs SET lease_expires_at = pg_catalog.now() - interval '5 seconds' WHERE id = %s",
            (job_id,),
        )

    # Reconcile #2: attempt_count 1 -> 2 (== max_attempts) => failed_permanent.
    with runtime_conn.transaction():
        assert runtime_conn.execute("SELECT public.reconcile_expired_leases()").fetchone()[0] == 1
        assert runtime_conn.execute(
            "SELECT public.renew_job_lease(%s, %s, 90)", (job_id, token_2)
        ).fetchone()[0] is False
        assert runtime_conn.execute("SELECT * FROM public.claim_next_job(90)").fetchone() is None

        set_owner_local(runtime_conn, owner_a)
        state_2 = runtime_conn.execute(
            "SELECT status, attempt_count, lease_token, failure_reason FROM public.jobs WHERE id = %s",
            (job_id,),
        ).fetchone()
        assert state_2[0] == "failed_permanent"
        assert state_2[1] == 2
        assert state_2[2] is None
        assert state_2[3] == "lease_expired_max_attempts_reached"


# ============================================================================
# 5. Append-only immutable security_audit_log (Gate #8)
# ============================================================================


def test_security_audit_log_append_only_and_scoped(
    runtime_conn: psycopg.Connection,
    migrator_conn: psycopg.Connection,
) -> None:
    actor_a = uuid.uuid4()
    actor_b = uuid.uuid4()

    # Unauthenticated deny event (actor_id IS NULL, decision = 'deny') is allowed (write-only; RETURNING blocked by SELECT RLS).
    with runtime_conn.transaction():
        runtime_conn.execute(
            """
            INSERT INTO public.security_audit_log
                (actor_id, scope_id, purpose, provider, data_class, decision, policy_version, reason)
            VALUES (NULL, NULL, 'missing_owner_ctx', 'internal', 'private', 'deny', 'v2.1', 'default_deny')
            """
        )

    with pytest.raises(errors.InsufficientPrivilege):
        with runtime_conn.transaction():
            runtime_conn.execute(
                """
                INSERT INTO public.security_audit_log
                    (actor_id, scope_id, purpose, provider, data_class, decision, policy_version, reason)
                VALUES (NULL, NULL, 'missing_owner_ctx', 'internal', 'private', 'deny', 'v2.1', 'default_deny')
                RETURNING id
                """
            )

    # Authenticated actor_a can INSERT and read its own audit entry.
    with runtime_conn.transaction():
        set_owner_local(runtime_conn, actor_a)
        audit_id = runtime_conn.execute(
            """
            INSERT INTO public.security_audit_log
                (actor_id, scope_id, purpose, provider, data_class, decision, consent_id, policy_version, reason)
            VALUES (%s, %s, 'ingest', 'internal', 'private', 'allow', %s, 'v2.1', 'ok')
            RETURNING id
            """,
            (actor_a, actor_a, uuid.uuid4()),
        ).fetchone()[0]
        assert runtime_conn.execute(
            "SELECT count(*) FROM public.security_audit_log WHERE id = %s", (audit_id,)
        ).fetchone()[0] == 1

        # UPDATE, DELETE, TRUNCATE MUST fail for app_runtime.
        with pytest.raises(errors.InsufficientPrivilege):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    "UPDATE public.security_audit_log SET decision = 'deny' WHERE id = %s", (audit_id,)
                )
        with pytest.raises(errors.InsufficientPrivilege):
            with runtime_conn.transaction():
                runtime_conn.execute(
                    "DELETE FROM public.security_audit_log WHERE id = %s", (audit_id,)
                )
        with pytest.raises(errors.InsufficientPrivilege):
            with runtime_conn.transaction():
                runtime_conn.execute("TRUNCATE TABLE public.security_audit_log")

    # Actor B cannot see Actor A's audit log entries.
    with runtime_conn.transaction():
        set_owner_local(runtime_conn, actor_b)
        assert runtime_conn.execute(
            "SELECT count(*) FROM public.security_audit_log WHERE id = %s", (audit_id,)
        ).fetchone()[0] == 0

    # Even the owner role (app_migrator) cannot mutate rows: FORCE RLS yields 0 affected rows on
    # UPDATE/DELETE (no migrator policy exists) and TRUNCATE is blocked by the append-only trigger.
    with migrator_conn.transaction():
        assert (
            migrator_conn.execute(
                "UPDATE public.security_audit_log SET reason = 'tampered' WHERE id = %s", (audit_id,)
            ).rowcount
            == 0
        )
        assert (
            migrator_conn.execute(
                "DELETE FROM public.security_audit_log WHERE id = %s", (audit_id,)
            ).rowcount
            == 0
        )
    with pytest.raises(errors.InsufficientPrivilege):
        with migrator_conn.transaction():
            migrator_conn.execute("TRUNCATE TABLE public.security_audit_log")

    # Confirm actor_a's row is still intact and unchanged.
    with runtime_conn.transaction():
        set_owner_local(runtime_conn, actor_a)
        assert runtime_conn.execute(
            "SELECT decision, reason FROM public.security_audit_log WHERE id = %s", (audit_id,)
        ).fetchone() == ("allow", "ok")
