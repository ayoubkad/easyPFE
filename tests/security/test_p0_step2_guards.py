"""P0.2 integration & security regression suite (Gates #3, #4, #8) against real PostgreSQL 16."""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import sys
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg
import pytest
from botocore.exceptions import ClientError
from psycopg import errors

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.config import ConfigurationError, Settings, validate_runtime_database_url  # noqa: E402
from core.documents.validation import (  # noqa: E402
    FileSizeExceededError,
    FileValidationError,
    InvalidFilenameError,
    InvalidPdfMagicError,
    sanitize_filename,
    validate_pdf_bytes,
    validate_pdf_stream,
)
from core.egress.egress_policy import (  # noqa: E402
    ConsentRecord,
    EgressDeniedError,
    EgressGuardedClient,
    EgressPolicy,
    InMemoryConsentStore,
    MockOutboundProvider,
)
from core.publishing.canonical_hash import compute_draft_hash  # noqa: E402
from core.publishing.service import (  # noqa: E402
    ContradictoryApprovalError,
    DraftHashMismatchError,
    MissingApprovalError,
    OwnerAutoApprovalError,
    PublicationStateError,
    PublishingService,
)
from infrastructure.postgres.migrate import apply_migrations  # noqa: E402
from infrastructure.postgres.pool import create_runtime_pool  # noqa: E402
from infrastructure.postgres.session import (  # noqa: E402
    InvalidOwnerContextError,
    SessionManager,
    TransactionBoundaryError,
    set_owner_local,
)
from infrastructure.storage.object_store import (  # noqa: E402
    IntegrityError,
    LocalFilesystemObjectStore,
    S3ObjectStore,
    StoragePathError,
    build_approved_key,
    build_quarantine_key,
)

MIGRATOR_DATABASE_URL = os.environ.get(
    "MIGRATOR_DATABASE_URL",
    "postgresql://app_migrator:localdev_migrator_pw@127.0.0.1:5432/easypfe",
)
RUNTIME_DATABASE_URL = os.environ.get(
    "RUNTIME_DATABASE_URL",
    "postgresql://app_runtime:localdev_runtime_pw@127.0.0.1:5432/easypfe",
)


def _sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _make_sample_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "company_name": "Atlas Labs",
        "title": "Plateforme RAG PFE",
        "description": "Conception d'un moteur RAG sécurisé avec PostgreSQL 16.",
        "stack_tags": ["Python", "PostgreSQL"],
        "alternative_skill_groups": [["FastAPI", "Django"], ["Docker", "Podman"]],
        "deadline_at": "2027-03-15T12:00:00+00:00",
        "deadline_status": "known",
        "apply_contact": "careers@atlas-labs.invalid",
        "page_number": 2,
        "source_excerpt": "Sujet #4 - Plateforme RAG sécurisée (échéance 15 mars 2027).",
        "confidence_score": 0.91,
        "status": "draft",
        "updated_at": "2026-12-23T10:00:00Z",
    }
    payload.update(overrides)
    return payload


def _insert_doc_and_version(
    conn: psycopg.Connection,
    *,
    owner_id: uuid.UUID,
    content_hash: str,
    storage_key: str,
    scope_id: uuid.UUID | None = None,
    data_class: str = "private",
    title: str = "Brochure PFE 2027",
) -> tuple[uuid.UUID, uuid.UUID]:
    resolved_scope = owner_id if scope_id is None else scope_id
    doc_id = conn.execute(
        """
        INSERT INTO public.documents (scope_id, owner_id, data_class, title, source_type)
        VALUES (%s, %s, %s, %s, 'pdf_upload')
        RETURNING id
        """,
        (resolved_scope, owner_id, data_class, title),
    ).fetchone()[0]
    ver_id = conn.execute(
        """
        INSERT INTO public.document_versions
            (document_id, scope_id, owner_id, version_number, content_hash, storage_tier, storage_key, page_count)
        VALUES (%s, %s, %s, 1, %s, 'quarantine', %s, 3)
        RETURNING id
        """,
        (doc_id, resolved_scope, owner_id, content_hash, storage_key),
    ).fetchone()[0]
    return doc_id, ver_id


def _seed_doc_version_and_draft(
    session_manager: SessionManager,
    store: LocalFilesystemObjectStore,
    *,
    owner_id: uuid.UUID,
    pdf_bytes: bytes,
    payload: dict[str, Any],
    status: str = "in_review",
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, str, str, str]:
    content_hash = _sha256_hex(pdf_bytes)
    draft_hash = compute_draft_hash(payload)
    with session_manager.scoped_tx(owner_id) as conn:
        doc_id = conn.execute(
            """
            INSERT INTO public.documents (scope_id, owner_id, data_class, title, source_type)
            VALUES (%s, %s, 'private', 'Book PFE', 'pdf_upload')
            RETURNING id
            """,
            (owner_id, owner_id),
        ).fetchone()[0]
        # Allocate version id first via deterministic UUID so storage_key follows canonical prefix.
        version_id = uuid.uuid4()
        qkey = store.put_quarantine(owner_id, version_id, "brochure.pdf", pdf_bytes)
        conn.execute(
            """
            INSERT INTO public.document_versions
                (id, document_id, scope_id, owner_id, version_number, content_hash, storage_tier, storage_key, page_count)
            VALUES (%s, %s, %s, %s, 1, %s, 'quarantine', %s, 3)
            """,
            (version_id, doc_id, owner_id, owner_id, content_hash, qkey),
        )
        draft_id = conn.execute(
            """
            INSERT INTO public.sujet_drafts
                (scope_id, owner_id, document_version_id, draft_hash, status,
                 payload_json, page_number, source_excerpt, confidence_score)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s)
            RETURNING id
            """,
            (
                owner_id,
                owner_id,
                version_id,
                draft_hash,
                status,
                json.dumps(payload),
                payload.get("page_number"),
                payload.get("source_excerpt"),
                payload.get("confidence_score"),
            ),
        ).fetchone()[0]
    return doc_id, version_id, draft_id, qkey, content_hash, draft_hash


@pytest.fixture(scope="session", autouse=True)
def _ensure_migrations() -> None:
    apply_migrations(MIGRATOR_DATABASE_URL)


@pytest.fixture
def single_conn_session_manager() -> Iterator[SessionManager]:
    pool = create_runtime_pool(RUNTIME_DATABASE_URL, min_size=1, max_size=1, timeout=5.0)
    try:
        yield SessionManager(pool)
    finally:
        pool.close()


# ============================================================================
# 1. Config, Pool Role Restriction, Pool Reuse (max_size=1) & 2-Account Isolation
# ============================================================================


def test_config_and_pool_reject_privileged_roles() -> None:
    with pytest.raises(ConfigurationError):
        validate_runtime_database_url("postgresql://postgres:secret@127.0.0.1:5432/easypfe")
    with pytest.raises(ConfigurationError):
        validate_runtime_database_url("postgresql://app_migrator:secret@127.0.0.1:5432/easypfe")
    with pytest.raises(ConfigurationError):
        validate_runtime_database_url("postgresql://127.0.0.1:5432/easypfe")
    with pytest.raises(ConfigurationError):
        validate_runtime_database_url(
            "postgresql://app_runtime:pw@127.0.0.1:5432/easypfe?options=-c%20app.current_owner_id%3Dabc"
        )
    # Secrets must not appear in Settings repr or validation errors.
    settings = Settings(runtime_database_url=RUNTIME_DATABASE_URL, s3_secret_access_key="TOPSECRET")
    assert "localdev_runtime_pw" not in repr(settings)
    assert "TOPSECRET" not in repr(settings)


def test_pool_reuse_max_size_1_two_account_isolation_and_public_read(
    single_conn_session_manager: SessionManager,
) -> None:
    sm = single_conn_session_manager
    owner_a = uuid.uuid4()
    owner_b = uuid.uuid4()
    shared_pdf_hash = _sha256_hex(f"identical-pdf-{uuid.uuid4()}")

    with pytest.raises(InvalidOwnerContextError):
        with sm.scoped_tx(""):
            pass

    # Account A stores a private document and captures the backend PID to prove reuse.
    with sm.scoped_tx(owner_a) as conn:
        pid_a = conn.info.backend_pid
        assert conn.execute("SELECT current_user").fetchone()[0] == "app_runtime"
        with pytest.raises(TransactionBoundaryError):
            # Transaction boundary check using a separate autocommit probe.
            with psycopg.connect(RUNTIME_DATABASE_URL, autocommit=True) as auto_conn:
                set_owner_local(auto_conn, owner_a)
        doc_a, ver_a = _insert_doc_and_version(
            conn,
            owner_id=owner_a,
            content_hash=shared_pdf_hash,
            storage_key=f"quarantine/{owner_a}/{uuid.uuid4()}/shared.pdf",
        )

    # Account B reuses the exact same physical connection (max_size=1) with zero leak from A.
    with sm.scoped_tx(owner_b) as conn:
        assert conn.info.backend_pid == pid_a
        assert conn.execute("SELECT count(*) FROM public.documents WHERE id = %s", (doc_a,)).fetchone()[0] == 0
        assert (
            conn.execute("SELECT count(*) FROM public.document_versions WHERE id = %s", (ver_a,)).fetchone()[0]
            == 0
        )
        # Both accounts can store identical content_hash because UNIQUE is scoped by (scope_id, content_hash).
        doc_b, ver_b = _insert_doc_and_version(
            conn,
            owner_id=owner_b,
            content_hash=shared_pdf_hash,
            storage_key=f"quarantine/{owner_b}/{uuid.uuid4()}/shared.pdf",
        )
        assert doc_b != doc_a and ver_b != ver_a

    # public_read_tx() reuses the same connection, has empty owner context, is READ ONLY, and sees 0 private rows.
    with sm.public_read_tx() as conn:
        assert conn.info.backend_pid == pid_a
        assert (
            conn.execute("SELECT NULLIF(pg_catalog.current_setting('app.current_owner_id', true), '')").fetchone()[0]
            is None
        )
        assert conn.execute("SELECT count(*) FROM public.documents").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM public.document_versions").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM public.sujet_drafts").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM public.review_decisions").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM public.security_audit_log").fetchone()[0] == 0
        with pytest.raises(errors.ReadOnlySqlTransaction):
            with conn.transaction():
                conn.execute(
                    """
                    INSERT INTO public.security_audit_log
                        (actor_id, scope_id, purpose, provider, data_class, decision, policy_version, reason)
                    VALUES (NULL, NULL, 'probe', 'internal', 'public', 'deny', 'v2.1', 'ro_check')
                    """
                )


# ============================================================================
# 2. EgressPolicy Default Deny, No Provider Fallback & Zero Leak (Gate #3 / #8)
# ============================================================================


def test_egress_policy_default_deny_no_fallback_and_zero_secret_leak(
    single_conn_session_manager: SessionManager,
    caplog: pytest.LogCaptureFixture,
) -> None:
    sm = single_conn_session_manager
    actor_a = uuid.uuid4()
    actor_b = uuid.uuid4()
    consent_store = InMemoryConsentStore()
    policy = EgressPolicy(
        sm,
        allowed_providers=frozenset({"provider_x", "provider_y"}),
        community_pending_allowed_pairs=frozenset(),
        consent_store=consent_store,
    )

    provider_x = MockOutboundProvider("provider_x")
    provider_y = MockOutboundProvider("provider_y")
    client_x = EgressGuardedClient(policy, provider_name="provider_x", provider_fn=provider_x.invoke)
    client_y = EgressGuardedClient(policy, provider_name="provider_y", provider_fn=provider_y.invoke)

    synthetic_doc_secret = "SYNTH_PRIVATE_CV_SECRET_9f8e7d6c5b4a_NEVER_LOG"
    synthetic_api_key = "sk-proj-1234567890abcdefghijklmnop9999"

    caplog.set_level(logging.DEBUG, logger="easypfe.security.egress_policy")

    # (a) Private file without consent_id -> denied, call_count == 0, audit records 'deny'.
    with pytest.raises(EgressDeniedError) as exc_info:
        client_x.call(
            actor_id=actor_a,
            scope_id=actor_a,
            purpose="private_pdf_ocr",
            data_class="private",
            consent_id=None,
            payload={"document_text": synthetic_doc_secret},
        )
    assert exc_info.value.decision.decision == "deny"
    assert exc_info.value.decision.reason == "missing_consent_id"
    assert provider_x.call_count == 0

    # (b) Private file with consent bound to Provider X -> calling Provider Y is denied (no fallback).
    consent_id = uuid.uuid4()
    consent_store.register(
        ConsentRecord(
            consent_id=consent_id,
            actor_id=actor_a,
            scope_id=actor_a,
            purpose="private_pdf_ocr",
            provider="provider_x",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        )
    )
    with pytest.raises(EgressDeniedError) as exc_y:
        client_y.call(
            actor_id=actor_a,
            scope_id=actor_a,
            purpose="private_pdf_ocr",
            data_class="private",
            consent_id=consent_id,
            payload={"document_text": synthetic_doc_secret},
        )
    assert exc_y.value.decision.reason == "consent_provider_mismatch"
    assert provider_y.call_count == 0
    assert provider_x.call_count == 0

    # Valid call to Provider X succeeds and increments only Provider X.
    resp = client_x.call(
        actor_id=actor_a,
        scope_id=actor_a,
        purpose="private_pdf_ocr",
        data_class="private",
        consent_id=consent_id,
        payload={"document_text": synthetic_doc_secret},
    )
    assert resp["provider"] == "provider_x"
    assert provider_x.call_count == 1
    assert provider_y.call_count == 0

    # Revoked consent and wrong-actor consent are denied.
    consent_store.revoke(consent_id)
    with pytest.raises(EgressDeniedError) as exc_rev:
        client_x.call(
            actor_id=actor_a,
            scope_id=actor_a,
            purpose="private_pdf_ocr",
            data_class="private",
            consent_id=consent_id,
            payload={"document_text": synthetic_doc_secret},
        )
    assert exc_rev.value.decision.reason == "consent_revoked"
    assert provider_x.call_count == 1

    # Expired consent is denied.
    expired_consent = uuid.uuid4()
    consent_store.register(
        ConsentRecord(
            consent_id=expired_consent,
            actor_id=actor_a,
            scope_id=actor_a,
            purpose="private_pdf_ocr",
            provider="provider_x",
            expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
    )
    d_expired = policy.authorize(
        actor_id=actor_a,
        scope_id=actor_a,
        purpose="private_pdf_ocr",
        provider="provider_x",
        data_class="private",
        consent_id=expired_consent,
    )
    assert not d_expired.allowed and d_expired.reason == "consent_expired"

    # community_pending defaults to deny (manual review) without consent/policy allowlist.
    d_comm = policy.authorize(
        actor_id=actor_a,
        scope_id=actor_a,
        purpose="public_extraction",
        provider="provider_x",
        data_class="community_pending",
        consent_id=None,
    )
    assert not d_comm.allowed and d_comm.reason == "community_pending_requires_manual_review"

    # public succeeds only for allowlisted provider + purpose.
    d_pub_ok = policy.authorize(
        actor_id=actor_a,
        scope_id=actor_a,
        purpose="public_extraction",
        provider="provider_x",
        data_class="public",
    )
    assert d_pub_ok.allowed and d_pub_ok.decision == "allow"

    d_pub_bad_prov = policy.authorize(
        actor_id=actor_a,
        scope_id=actor_a,
        purpose="public_extraction",
        provider="evil_unlisted_provider",
        data_class="public",
    )
    assert not d_pub_bad_prov.allowed and d_pub_bad_prov.reason == "provider_not_allowlisted"

    # Unauthenticated request denies and persists cleanly with actor_id IS NULL (no RETURNING).
    d_anon = policy.authorize(
        actor_id=None,
        scope_id=None,
        purpose="public_extraction",
        provider="provider_x",
        data_class="public",
    )
    assert not d_anon.allowed and d_anon.audit_id is None and d_anon.reason == "missing_actor_id"

    # Secret pattern in metadata or provider triggers immediate deny + redaction.
    d_secret = policy.authorize(
        actor_id=actor_a,
        scope_id=actor_a,
        purpose="private_pdf_ocr",
        provider=synthetic_api_key,
        data_class="private",
        consent_id=consent_id,
        metadata={"note": f"api_key={synthetic_api_key}"},
    )
    assert not d_secret.allowed and d_secret.reason == "secret_pattern_detected"
    assert synthetic_api_key not in d_secret.provider

    # Verify audit log contents strictly scoped to actor_a and contain ZERO secret markers.
    with sm.scoped_tx(actor_a) as conn:
        rows = conn.execute(
            """
            SELECT purpose, provider, data_class, decision, reason
            FROM public.security_audit_log
            WHERE actor_id = %s
            """,
            (actor_a,),
        ).fetchall()
    assert len(rows) >= 8
    decisions_reasons = {(r[3], r[4]) for r in rows}
    assert ("deny", "missing_consent_id") in decisions_reasons
    assert ("deny", "consent_provider_mismatch") in decisions_reasons
    assert ("allow", "private_consent_verified") in decisions_reasons
    assert ("deny", "secret_pattern_detected") in decisions_reasons

    flattened_audit = json.dumps(rows)
    assert synthetic_doc_secret not in flattened_audit
    assert synthetic_api_key not in flattened_audit
    assert synthetic_doc_secret not in caplog.text
    assert synthetic_api_key not in caplog.text

    # Actor B sees zero of Actor A's audit records.
    with sm.scoped_tx(actor_b) as conn:
        assert conn.execute("SELECT count(*) FROM public.security_audit_log").fetchone()[0] == 0


# ============================================================================
# 3. PDF Validation & Segmented Object Store (S3/R2 + Local FS)
# ============================================================================


def test_pdf_validation_and_filename_sanitization() -> None:
    good_pdf = b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n"
    assert validate_pdf_bytes(good_pdf, max_size_bytes=1024) == _sha256_hex(good_pdf)
    assert validate_pdf_stream(io.BytesIO(good_pdf), max_size_bytes=1024) == (
        _sha256_hex(good_pdf),
        len(good_pdf),
    )

    for bad in (b"MZ\x90\x00exe", b"%PDF-evil", b" %PDF-1.4\n", b"<html>"):
        with pytest.raises(InvalidPdfMagicError):
            validate_pdf_bytes(bad)
        with pytest.raises(InvalidPdfMagicError):
            validate_pdf_stream(io.BytesIO(bad))

    with pytest.raises(FileValidationError):
        validate_pdf_bytes(b"")
    with pytest.raises(FileSizeExceededError):
        validate_pdf_bytes(good_pdf, max_size_bytes=10)
    with pytest.raises(FileSizeExceededError):
        validate_pdf_stream(io.BytesIO(good_pdf), max_size_bytes=10)

    assert sanitize_filename("../../etc/passwd.pdf") == "passwd.pdf"
    assert sanitize_filename(r"C:\Users\bob\résumé finale.pdf") == "resume_finale.pdf"
    assert sanitize_filename("CON.pdf") == "file_CON.pdf"
    for bad_name in ("", "..", "a\x00b.pdf", "script.exe", ".pdf", "evil.pdf.sh", "bad\nname.pdf"):
        with pytest.raises(InvalidFilenameError):
            sanitize_filename(bad_name)


class _FakeBody:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def iter_chunks(self, chunk_size: int = 65536) -> Iterator[bytes]:
        for idx in range(0, len(self._data), chunk_size):
            yield self._data[idx : idx + chunk_size]

    def close(self) -> None:
        return None


class _FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        key = (kwargs["Bucket"], kwargs["Key"])
        if kwargs.get("IfNoneMatch") == "*" and key in self.objects:
            raise ClientError(
                {"Error": {"Code": "PreconditionFailed", "Message": "Exists"}, "ResponseMetadata": {"HTTPStatusCode": 412}},
                "PutObject",
            )
        body = kwargs["Body"]
        raw = body.read() if hasattr(body, "read") else bytes(body)
        self.objects[key] = raw
        return {}

    def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        if (Bucket, Key) not in self.objects:
            raise ClientError(
                {"Error": {"Code": "NoSuchKey", "Message": "Missing"}, "ResponseMetadata": {"HTTPStatusCode": 404}},
                "HeadObject",
            )
        return {"ContentLength": len(self.objects[(Bucket, Key)])}

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        if (Bucket, Key) not in self.objects:
            raise ClientError(
                {"Error": {"Code": "NoSuchKey", "Message": "Missing"}, "ResponseMetadata": {"HTTPStatusCode": 404}},
                "GetObject",
            )
        return {"Body": _FakeBody(self.objects[(Bucket, Key)])}


def test_object_store_prefix_isolation_symlink_block_and_s3_adapter(tmp_path: Path) -> None:
    scope_a = uuid.uuid4()
    scope_b = uuid.uuid4()
    ver_id = uuid.uuid4()
    pdf_v1 = b"%PDF-1.4\noriginal\n%%EOF\n"
    pdf_tampered = b"%PDF-1.4\ntampered\n%%EOF\n"
    hash_v1 = _sha256_hex(pdf_v1)

    local = LocalFilesystemObjectStore(tmp_path / "store")
    qkey_a = local.put_quarantine(scope_a, ver_id, "book.pdf", pdf_v1)

    # Cross-scope promotion and traversal keys are blocked.
    with pytest.raises(StoragePathError):
        local.promote_to_approved(scope_b, ver_id, qkey_a, hash_v1)
    with pytest.raises(StoragePathError):
        local.promote_to_approved(scope_a, ver_id, f"quarantine/{scope_a}/{ver_id}/../other.pdf", hash_v1)
    approved_key = build_approved_key(ver_id, hash_v1)
    with pytest.raises(StoragePathError):
        local.promote_to_approved(scope_a, ver_id, approved_key, hash_v1)

    # Symlink injection inside object store root is blocked.
    outside = tmp_path / "outside.pdf"
    outside.write_bytes(pdf_v1)
    sym_ver = uuid.uuid4()
    sym_dir = tmp_path / "store" / "quarantine" / str(scope_a) / str(sym_ver)
    sym_dir.mkdir(parents=True)
    os.symlink(outside, sym_dir / "sym.pdf")
    with pytest.raises(StoragePathError):
        local.promote_to_approved(scope_a, sym_ver, f"quarantine/{scope_a}/{sym_ver}/sym.pdf", hash_v1)

    # S3ObjectStore (boto3 contract) enforces SHA-256 verification and immutability.
    fake_s3 = _FakeS3Client()
    s3_store = S3ObjectStore(bucket="easypfe-test", client=fake_s3)
    s3_qkey = s3_store.put_quarantine(scope_a, ver_id, "book.pdf", pdf_tampered)
    with pytest.raises(IntegrityError):
        s3_store.promote_to_approved(scope_a, ver_id, s3_qkey, hash_v1)
    assert not s3_store.exists(approved_key)

    s3_store.put_quarantine(scope_a, ver_id, "book.pdf", pdf_v1)
    assert s3_store.promote_to_approved(scope_a, ver_id, s3_qkey, hash_v1) == approved_key
    # Idempotent re-promotion succeeds.
    assert s3_store.promote_to_approved(scope_a, ver_id, s3_qkey, hash_v1) == approved_key
    # Overwriting quarantine does not alter approved object.
    s3_store.put_quarantine(scope_a, ver_id, "book.pdf", pdf_tampered)
    assert s3_store.read_bytes(approved_key) == pdf_v1
    # Conflicting pre-existing approved object raises IntegrityError.
    fake_s3.objects[("easypfe-test", approved_key)] = pdf_tampered
    s3_store.put_quarantine(scope_a, ver_id, "book.pdf", pdf_v1)
    with pytest.raises(IntegrityError):
        s3_store.promote_to_approved(scope_a, ver_id, s3_qkey, hash_v1)


# ============================================================================
# 4. Canonical Hash, TOCTOU, Pre-Signed Overwrite & Approval Gate (Gate #4 / #8)
# ============================================================================


def test_canonical_hash_normalization_and_volatile_fields() -> None:
    base = _make_sample_payload(
        title="  Ing\u00e9nieur IA  ",  # NFC 'é'
        deadline_at="2027-03-15T12:00:00Z",
        confidence_score=0.42,
        status="draft",
        updated_at="2026-01-01T00:00:00Z",
        id="internal-id-1",
    )
    equivalent = _make_sample_payload(
        title="Ing\u0065\u0301nieur IA",  # NFD 'e' + combining acute
        deadline_at="2027-03-15T13:00:00+01:00",  # Same instant in UTC+1
        confidence_score=0.99,  # volatile
        status="approved",  # volatile
        updated_at="2027-12-31T23:59:59Z",  # volatile
        id="internal-id-2",  # volatile
    )
    assert compute_draft_hash(base) == compute_draft_hash(equivalent)

    mutated = dict(base)
    mutated["title"] = "Ingénieur Data"
    assert compute_draft_hash(mutated) != compute_draft_hash(base)


def test_approval_gate_toctou_quarantine_overwrite_and_withdrawal(
    single_conn_session_manager: SessionManager,
    tmp_path: Path,
) -> None:
    sm = single_conn_session_manager
    store = LocalFilesystemObjectStore(tmp_path / "storage")
    publisher = PublishingService(sm, store)

    owner_a = uuid.uuid4()
    reviewer_1 = uuid.uuid4()
    reviewer_2 = uuid.uuid4()

    pdf_original = b"%PDF-1.7\nverified brochure content\n%%EOF\n"
    pdf_overwritten = b"%PDF-1.7\nMALICIOUS PRESIGNED OVERWRITE\n%%EOF\n"
    payload = _make_sample_payload()

    _, ver_1, draft_1, qkey_1, content_hash_1, draft_hash_1 = _seed_doc_version_and_draft(
        sm, store, owner_id=owner_a, pdf_bytes=pdf_original, payload=payload, status="in_review"
    )

    # (1) Publishing without review_decision fails.
    with pytest.raises(MissingApprovalError):
        publisher.publish_sujet(
            owner_id=owner_a,
            reviewer_id=reviewer_1,
            document_version_id=ver_1,
            sujet_draft_id=draft_1,
            review_decision_id=uuid.uuid4(),
        )

    # (2) Owner auto-approval is rejected in record_review_decision AND publish_sujet.
    with pytest.raises(OwnerAutoApprovalError):
        publisher.record_review_decision(
            owner_id=owner_a,
            reviewer_id=owner_a,
            document_version_id=ver_1,
            sujet_draft_id=draft_1,
            draft_hash=draft_hash_1,
            decision="approved",
        )
    with pytest.raises(OwnerAutoApprovalError):
        publisher.publish_sujet(
            owner_id=owner_a,
            reviewer_id=owner_a,
            document_version_id=ver_1,
            sujet_draft_id=draft_1,
            review_decision_id=uuid.uuid4(),
        )

    # (3) Record valid human approval, then verify double & contradictory approvals fail.
    decision_1 = publisher.record_review_decision(
        owner_id=owner_a,
        reviewer_id=reviewer_1,
        document_version_id=ver_1,
        sujet_draft_id=draft_1,
        draft_hash=draft_hash_1,
        decision="approved",
        reason="Verified against PDF page 2",
    )
    with pytest.raises(ContradictoryApprovalError):
        publisher.record_review_decision(
            owner_id=owner_a,
            reviewer_id=reviewer_2,
            document_version_id=ver_1,
            sujet_draft_id=draft_1,
            draft_hash=draft_hash_1,
            decision="rejected",
            reason="Contradictory attempt",
        )
    with pytest.raises(ContradictoryApprovalError):
        publisher.record_review_decision(
            owner_id=owner_a,
            reviewer_id=reviewer_1,
            document_version_id=ver_1,
            sujet_draft_id=draft_1,
            draft_hash=draft_hash_1,
            decision="approved",
            reason="Duplicate approval attempt",
        )

    # (4) Direct mutation of publishable payload after approval is blocked by DB trigger.
    tampered_payload = dict(payload, title="Tampered Title After Approval")
    with pytest.raises(errors.CheckViolation):
        with sm.scoped_tx(owner_a) as conn:
            conn.execute(
                "UPDATE public.sujet_drafts SET payload_json = %s::jsonb WHERE id = %s",
                (json.dumps(tampered_payload), draft_1),
            )

    # Even if a draft status is reset to 'draft' and payload mutated, publish_sujet() catches hash mismatch.
    pdf_second = b"%PDF-1.7\nsecond brochure content for toctou test\n%%EOF\n"
    _, ver_t, draft_t, qkey_t, _, draft_hash_t = _seed_doc_version_and_draft(
        sm, store, owner_id=owner_a, pdf_bytes=pdf_second, payload=payload, status="draft"
    )
    dec_t = publisher.record_review_decision(
        owner_id=owner_a,
        reviewer_id=reviewer_1,
        document_version_id=ver_t,
        sujet_draft_id=draft_t,
        draft_hash=draft_hash_t,
        decision="approved",
    )
    with sm.scoped_tx(owner_a) as conn:
        conn.execute("UPDATE public.sujet_drafts SET status = 'draft' WHERE id = %s", (draft_t,))
        conn.execute(
            "UPDATE public.sujet_drafts SET payload_json = %s::jsonb WHERE id = %s",
            (json.dumps(tampered_payload), draft_t),
        )
    with pytest.raises(DraftHashMismatchError):
        publisher.publish_sujet(
            owner_id=owner_a,
            reviewer_id=reviewer_1,
            document_version_id=ver_t,
            sujet_draft_id=draft_t,
            review_decision_id=dec_t.id,
        )

    # Direct DB insert of review_decision while draft remains 'in_review' still raises ContradictoryApprovalError.
    pdf_third = b"%PDF-1.7\nthird brochure content for unique violation test\n%%EOF\n"
    _, ver_u, draft_u, _, _, draft_hash_u = _seed_doc_version_and_draft(
        sm, store, owner_id=owner_a, pdf_bytes=pdf_third, payload=payload, status="in_review"
    )
    with sm.scoped_tx(reviewer_1) as conn:
        conn.execute(
            """
            INSERT INTO public.review_decisions
                (document_version_id, sujet_draft_id, draft_hash, reviewer_id, decision)
            VALUES (%s, %s, %s, %s, 'approved')
            """,
            (ver_u, draft_u, draft_hash_u, reviewer_1),
        )
    with pytest.raises(ContradictoryApprovalError):
        publisher.record_review_decision(
            owner_id=owner_a,
            reviewer_id=reviewer_2,
            document_version_id=ver_u,
            sujet_draft_id=draft_u,
            draft_hash=draft_hash_u,
            decision="rejected",
        )

    # (5) Pre-signed URL overwrite in quarantine/ BEFORE promotion raises IntegrityError & aborts publish.
    store.put_quarantine(owner_a, ver_1, "brochure.pdf", pdf_overwritten)
    with pytest.raises(IntegrityError):
        publisher.publish_sujet(
            owner_id=owner_a,
            reviewer_id=reviewer_1,
            document_version_id=ver_1,
            sujet_draft_id=draft_1,
            review_decision_id=decision_1.id,
        )
    assert not store.exists(build_approved_key(ver_1, content_hash_1))
    with sm.scoped_tx(owner_a) as conn:
        assert conn.execute(
            "SELECT storage_tier FROM public.document_versions WHERE id = %s", (ver_1,)
        ).fetchone()[0] == "quarantine"
    with sm.public_read_tx() as conn:
        assert conn.execute(
            "SELECT count(*) FROM public.public_active_sujets WHERE document_version_id = %s", (ver_1,)
        ).fetchone()[0] == 0

    # (6) Restore original PDF -> publish succeeds, promotes to immutable approved/, visible publicly.
    store.put_quarantine(owner_a, ver_1, "brochure.pdf", pdf_original)
    published = publisher.publish_sujet(
        owner_id=owner_a,
        reviewer_id=reviewer_1,
        document_version_id=ver_1,
        sujet_draft_id=draft_1,
        review_decision_id=decision_1.id,
    )
    assert published.approved_storage_key == build_approved_key(ver_1, content_hash_1)
    assert store.read_bytes(published.approved_storage_key) == pdf_original
    with sm.scoped_tx(owner_a) as conn:
        tier, skey = conn.execute(
            "SELECT storage_tier, storage_key FROM public.document_versions WHERE id = %s", (ver_1,)
        ).fetchone()
        assert (tier, skey) == ("approved", published.approved_storage_key)

    # (7) Overwriting quarantine/ AFTER publication leaves approved/ object untouched.
    store.put_quarantine(owner_a, ver_1, "brochure.pdf", pdf_overwritten)
    assert store.read_bytes(qkey_1) == pdf_overwritten
    assert store.read_bytes(published.approved_storage_key) == pdf_original
    assert store.verify_hash(published.approved_storage_key, content_hash_1)

    with sm.public_read_tx() as conn:
        assert conn.execute(
            "SELECT count(*) FROM public.public_active_sujets WHERE id = %s", (published.sujet_id,)
        ).fetchone()[0] == 1

    # (8) Multi-subject book: second approved draft from same already-approved document_version publishes cleanly.
    payload_2 = _make_sample_payload(title="Plateforme Data Engineering PFE", deadline_at=None, deadline_status="unknown")
    draft_hash_2 = compute_draft_hash(payload_2)
    with sm.scoped_tx(owner_a) as conn:
        draft_2 = conn.execute(
            """
            INSERT INTO public.sujet_drafts
                (scope_id, owner_id, document_version_id, draft_hash, status,
                 payload_json, page_number, source_excerpt, confidence_score)
            VALUES (%s, %s, %s, %s, 'in_review', %s::jsonb, 2, 'Extrait 2', 0.88)
            RETURNING id
            """,
            (owner_a, owner_a, ver_1, draft_hash_2, json.dumps(payload_2)),
        ).fetchone()[0]
    dec_2 = publisher.record_review_decision(
        owner_id=owner_a,
        reviewer_id=reviewer_1,
        document_version_id=ver_1,
        sujet_draft_id=draft_2,
        draft_hash=draft_hash_2,
        decision="approved",
    )
    pub_2 = publisher.publish_sujet(
        owner_id=owner_a,
        reviewer_id=reviewer_1,
        document_version_id=ver_1,
        sujet_draft_id=draft_2,
        review_decision_id=dec_2.id,
    )
    assert pub_2.approved_storage_key == published.approved_storage_key

    # (9) Immediate withdrawal removes sujet from public_active_sujets and redacts secret in audit reason.
    secret_reason = "api_key=sk-proj-9999999999abcdefghijklmnop"
    withdrawal = publisher.withdraw_sujet(published.sujet_id, reviewer_1, secret_reason)
    assert withdrawal.status == "withdrawn"
    assert withdrawal.withdrawn_at is not None

    with sm.public_read_tx() as conn:
        assert conn.execute(
            "SELECT count(*) FROM public.public_active_sujets WHERE id = %s", (published.sujet_id,)
        ).fetchone()[0] == 0
    with sm.scoped_tx(reviewer_1) as conn:
        audit_rows = conn.execute(
            "SELECT reason FROM public.security_audit_log WHERE actor_id = %s AND purpose = 'sujet_withdraw'",
            (reviewer_1,),
        ).fetchall()
        assert audit_rows == [("redacted",)]

    with pytest.raises(PublicationStateError):
        publisher.withdraw_sujet(published.sujet_id, reviewer_1, "duplicate withdrawal")
    assert qkey_t  # keep reference explicit
