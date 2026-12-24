"""Pytest fixtures for PostgreSQL 16 P0 Step 1 integration tests."""

from __future__ import annotations

import os
import sys
import uuid
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from infrastructure.postgres.migrate import apply_migrations  # noqa: E402

MIGRATOR_DATABASE_URL = os.environ.get(
    "MIGRATOR_DATABASE_URL",
    "postgresql://app_migrator:localdev_migrator_pw@127.0.0.1:5432/easypfe",
)
RUNTIME_DATABASE_URL = os.environ.get(
    "RUNTIME_DATABASE_URL",
    "postgresql://app_runtime:localdev_runtime_pw@127.0.0.1:5432/easypfe",
)


@pytest.fixture(scope="session", autouse=True)
def _ensure_schema_migrated() -> None:
    apply_migrations(MIGRATOR_DATABASE_URL)


@pytest.fixture(scope="session")
def runtime_dsn() -> str:
    return RUNTIME_DATABASE_URL


@pytest.fixture(scope="session")
def migrator_dsn() -> str:
    return MIGRATOR_DATABASE_URL


@pytest.fixture
def runtime_conn() -> Iterator[psycopg.Connection]:
    with psycopg.connect(RUNTIME_DATABASE_URL, autocommit=False) as conn:
        yield conn


@pytest.fixture
def migrator_conn() -> Iterator[psycopg.Connection]:
    with psycopg.connect(MIGRATOR_DATABASE_URL, autocommit=False) as conn:
        yield conn


@pytest.fixture
def cancel_active_jobs(migrator_conn: psycopg.Connection) -> Iterator[None]:
    """Isolate durable-queue tests by cancelling any leftover queued/running jobs."""
    with migrator_conn.transaction():
        migrator_conn.execute(
            """
            UPDATE public.jobs
            SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL
            WHERE status IN ('queued', 'running')
            """
        )
    yield
    with migrator_conn.transaction():
        migrator_conn.execute(
            """
            UPDATE public.jobs
            SET status = 'cancelled', lease_token = NULL, lease_expires_at = NULL
            WHERE status IN ('queued', 'running')
            """
        )


def set_owner_local(conn: psycopg.Connection, owner_id: uuid.UUID | str) -> None:
    """Apply transaction-scoped owner context (equivalent to SET LOCAL app.current_owner_id)."""
    conn.execute("SELECT pg_catalog.set_config('app.current_owner_id', %s, true)", (str(owner_id),))


def insert_document_and_version(
    conn: psycopg.Connection,
    *,
    owner_id: uuid.UUID,
    content_hash: str,
    scope_id: uuid.UUID | None = None,
    data_class: str = "private",
    title: str = "Test PFE Brochure",
    version_number: int = 1,
) -> tuple[uuid.UUID, uuid.UUID]:
    resolved_scope = owner_id if scope_id is None else scope_id
    doc_id = conn.execute(
        """
        INSERT INTO public.documents (scope_id, owner_id, data_class, title, source_type, source_url)
        VALUES (%s, %s, %s, %s, 'pdf_upload', 'https://example.invalid/doc.pdf')
        RETURNING id
        """,
        (resolved_scope, owner_id, data_class, title),
    ).fetchone()[0]
    ver_id = conn.execute(
        """
        INSERT INTO public.document_versions
            (document_id, scope_id, owner_id, version_number, content_hash, storage_tier, storage_key, page_count)
        VALUES (%s, %s, %s, %s, %s, 'quarantine', %s, 4)
        RETURNING id
        """,
        (doc_id, resolved_scope, owner_id, version_number, content_hash, f"quarantine/{owner_id}/{doc_id}/v{version_number}.pdf"),
    ).fetchone()[0]
    return doc_id, ver_id


def insert_draft(
    conn: psycopg.Connection,
    *,
    owner_id: uuid.UUID,
    document_version_id: uuid.UUID,
    draft_hash: str,
    scope_id: uuid.UUID | None = None,
    status: str = "draft",
    payload_json: str = '{"title": "Sujet PFE"}',
) -> uuid.UUID:
    resolved_scope = owner_id if scope_id is None else scope_id
    return conn.execute(
        """
        INSERT INTO public.sujet_drafts
            (scope_id, owner_id, document_version_id, draft_hash, status, payload_json, page_number, source_excerpt, confidence_score)
        VALUES (%s, %s, %s, %s, %s, %s::jsonb, 1, 'Extrait source', 0.9200)
        RETURNING id
        """,
        (resolved_scope, owner_id, document_version_id, draft_hash, status, payload_json),
    ).fetchone()[0]
