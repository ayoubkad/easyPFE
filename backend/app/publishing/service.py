"""Deterministic publication gate enforcing (document_version_id, draft_hash) approval."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from psycopg import errors
from psycopg.pq import TransactionStatus

from backend.app.config import DEFAULT_EGRESS_POLICY_VERSION
from backend.app.db.session import SessionManager, parse_owner_uuid, set_owner_local
from backend.app.publishing.canonical_hash import canonicalize_draft_payload, compute_draft_hash
from backend.app.security.egress_policy import redact_metadata_token
from backend.app.storage.object_store import (
    ObjectStore,
    StorageIntegrityError,
    build_approved_key,
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_DECISIONS = frozenset({"approved", "rejected"})


class ApprovalGateError(RuntimeError):
    """Base error raised when publication or review violates D4 invariants."""


class OwnerAutoApprovalError(ApprovalGateError):
    """Raised when a document owner attempts to self-approve their own draft."""


class DraftHashMismatchError(ApprovalGateError):
    """Raised when recomputed canonical draft_hash diverges from stored or approved hash."""


class MissingApprovalError(ApprovalGateError):
    """Raised when publishing without a matching approved review_decision."""


class ContradictoryApprovalError(ApprovalGateError):
    """Raised when attempting duplicate or contradictory decisions on (version_id, draft_hash)."""


class PublicationStateError(ApprovalGateError):
    """Raised when draft, document version, payload, or sujet state is invalid for the operation."""


@dataclass(frozen=True, slots=True)
class ReviewDecisionResult:
    """Persisted review decision bound to (document_version_id, draft_hash)."""

    id: UUID
    document_version_id: UUID
    sujet_draft_id: UUID
    draft_hash: str
    reviewer_id: UUID
    decision: str
    reason: str | None


@dataclass(frozen=True, slots=True)
class PublishedSujetResult:
    """Published catalog entry linked to its verified approval and immutable approved/ object."""

    sujet_id: UUID
    document_version_id: UUID
    approved_draft_hash: str
    review_decision_id: UUID
    approved_storage_key: str
    status: str


@dataclass(frozen=True, slots=True)
class WithdrawalResult:
    """Result of immediate withdrawal from public_active_sujets."""

    sujet_id: UUID
    status: str
    withdrawn_at: datetime


def _validate_hash(draft_hash: str) -> str:
    if not isinstance(draft_hash, str) or not _SHA256_HEX_RE.match(draft_hash):
        raise DraftHashMismatchError("draft_hash must be a 64-character lowercase SHA-256 hex digest")
    return draft_hash


def _extract_publishable_columns(
    payload: dict[str, Any],
) -> tuple[str, str, list[str], str | None, str, dict[str, Any]]:
    canonical = canonicalize_draft_payload(payload)

    company_name = canonical["company_name"]
    if not isinstance(company_name, str) or not company_name:
        raise PublicationStateError("Publishable draft must define a non-empty company_name")

    title = canonical["title"]
    if not isinstance(title, str) or not title:
        raise PublicationStateError("Publishable draft must define a non-empty title")

    raw_tags = canonical["stack_tags"]
    if raw_tags is None:
        stack_tags: list[str] = []
    elif isinstance(raw_tags, list) and all(isinstance(tag, str) for tag in raw_tags):
        stack_tags = [tag for tag in raw_tags if tag]
    else:
        raise PublicationStateError("stack_tags must be a list of strings or null")

    deadline_at = canonical["deadline_at"]
    raw_deadline_status = canonical["deadline_status"]
    if deadline_at is None:
        if raw_deadline_status in (None, "", "unknown"):
            deadline_status = "unknown"
        else:
            raise PublicationStateError(
                "deadline_status must be 'unknown' when deadline_at is absent"
            )
    else:
        if raw_deadline_status in (None, "", "known"):
            deadline_status = "known"
        else:
            raise PublicationStateError(
                "deadline_status must be 'known' when deadline_at is present"
            )

    return company_name, title, stack_tags, deadline_at, deadline_status, canonical


class PublishingService:
    """Enforces human review approval, canonical hashing, object promotion, and withdrawal."""

    def __init__(
        self,
        session_manager: SessionManager,
        object_store: ObjectStore,
        *,
        policy_version: str = DEFAULT_EGRESS_POLICY_VERSION,
    ) -> None:
        self._session_manager = session_manager
        self._object_store = object_store
        self._policy_version = policy_version

    def record_review_decision(
        self,
        *,
        owner_id: UUID | str,
        reviewer_id: UUID | str,
        document_version_id: UUID | str,
        sujet_draft_id: UUID | str,
        draft_hash: str,
        decision: str,
        reason: str | None = None,
    ) -> ReviewDecisionResult:
        """Record an append-only human review decision bound to (document_version_id, draft_hash)."""
        owner_uuid = parse_owner_uuid(owner_id, field_name="owner_id")
        reviewer_uuid = parse_owner_uuid(reviewer_id, field_name="reviewer_id")
        version_uuid = parse_owner_uuid(document_version_id, field_name="document_version_id")
        draft_uuid = parse_owner_uuid(sujet_draft_id, field_name="sujet_draft_id")
        expected_hash = _validate_hash(draft_hash)

        if decision not in _VALID_DECISIONS:
            raise PublicationStateError(f"decision must be one of {sorted(_VALID_DECISIONS)}")
        if decision == "approved" and reviewer_uuid == owner_uuid:
            raise OwnerAutoApprovalError("Document owner cannot self-approve a draft in P0/P1")

        safe_reason = (
            redact_metadata_token(reason, fallback="redacted", max_len=256)
            if reason is not None
            else None
        )

        with self._session_manager.scoped_tx(owner_uuid) as conn:
            row = conn.execute(
                """
                SELECT id, document_version_id, draft_hash, status, payload_json
                FROM public.sujet_drafts
                WHERE id = %s AND document_version_id = %s
                FOR UPDATE
                """,
                (draft_uuid, version_uuid),
            ).fetchone()
            if row is None:
                raise MissingApprovalError("Draft not found for owner and document_version_id")

            _, _, stored_hash, draft_status, payload_json = row
            computed_hash = compute_draft_hash(payload_json)
            if computed_hash != stored_hash or computed_hash != expected_hash:
                raise DraftHashMismatchError(
                    "Canonical draft_hash does not match stored draft or requested hash"
                )

            if draft_status == "superseded":
                raise PublicationStateError("Cannot review a superseded draft")
            if draft_status in ("approved", "rejected"):
                raise ContradictoryApprovalError(
                    f"Draft already finalized with status={draft_status!r}"
                )

            try:
                set_owner_local(conn, reviewer_uuid)
                decision_id = conn.execute(
                    """
                    INSERT INTO public.review_decisions
                        (document_version_id, sujet_draft_id, draft_hash, reviewer_id, decision, reason)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (version_uuid, draft_uuid, computed_hash, reviewer_uuid, decision, safe_reason),
                ).fetchone()[0]
            except errors.UniqueViolation as exc:
                raise ContradictoryApprovalError(
                    "A review decision already exists for (document_version_id, draft_hash)"
                ) from exc
            finally:
                if conn.info.transaction_status == TransactionStatus.INTRANS:
                    set_owner_local(conn, owner_uuid)

            updated = conn.execute(
                """
                UPDATE public.sujet_drafts
                SET status = %s
                WHERE id = %s AND status IN ('draft', 'in_review')
                """,
                (decision, draft_uuid),
            )
            if updated.rowcount != 1:
                raise PublicationStateError("Failed to transition draft status after review")

        return ReviewDecisionResult(
            id=decision_id,
            document_version_id=version_uuid,
            sujet_draft_id=draft_uuid,
            draft_hash=computed_hash,
            reviewer_id=reviewer_uuid,
            decision=decision,
            reason=safe_reason,
        )

    def publish_sujet(
        self,
        *,
        owner_id: UUID | str,
        reviewer_id: UUID | str,
        document_version_id: UUID | str,
        sujet_draft_id: UUID | str,
        review_decision_id: UUID | str,
    ) -> PublishedSujetResult:
        """Verify draft hash + human approval, promote document to approved/, then insert sujet."""
        owner_uuid = parse_owner_uuid(owner_id, field_name="owner_id")
        reviewer_uuid = parse_owner_uuid(reviewer_id, field_name="reviewer_id")
        version_uuid = parse_owner_uuid(document_version_id, field_name="document_version_id")
        draft_uuid = parse_owner_uuid(sujet_draft_id, field_name="sujet_draft_id")
        decision_uuid = parse_owner_uuid(review_decision_id, field_name="review_decision_id")

        if reviewer_uuid == owner_uuid:
            raise OwnerAutoApprovalError("Document owner cannot self-approve publication in P0/P1")

        with self._session_manager.scoped_tx(owner_uuid) as conn:
            draft_row = conn.execute(
                """
                SELECT scope_id, draft_hash, status, payload_json
                FROM public.sujet_drafts
                WHERE id = %s AND document_version_id = %s
                FOR UPDATE
                """,
                (draft_uuid, version_uuid),
            ).fetchone()
            if draft_row is None:
                raise MissingApprovalError("Draft not found for owner and document_version_id")

            draft_scope_id, stored_draft_hash, draft_status, payload_json = draft_row
            if draft_status in ("rejected", "superseded"):
                raise PublicationStateError(f"Cannot publish draft in status={draft_status!r}")

            computed_hash = compute_draft_hash(payload_json)
            if computed_hash != stored_draft_hash:
                raise DraftHashMismatchError(
                    "Recomputed canonical draft_hash does not match stored draft_hash"
                )

            version_row = conn.execute(
                """
                SELECT scope_id, content_hash, storage_tier, storage_key
                FROM public.document_versions
                WHERE id = %s
                FOR UPDATE
                """,
                (version_uuid,),
            ).fetchone()
            if version_row is None:
                raise PublicationStateError("Document version not found for owner")
            doc_scope_id, content_hash, storage_tier, storage_key = version_row
            if doc_scope_id != draft_scope_id:
                raise PublicationStateError("Draft scope_id does not match document_version scope_id")

            # Verify append-only review_decision under reviewer RLS scope.
            try:
                set_owner_local(conn, reviewer_uuid)
                decision_row = conn.execute(
                    """
                    SELECT document_version_id, sujet_draft_id, draft_hash, reviewer_id, decision
                    FROM public.review_decisions
                    WHERE id = %s
                    """,
                    (decision_uuid,),
                ).fetchone()
            finally:
                if conn.info.transaction_status == TransactionStatus.INTRANS:
                    set_owner_local(conn, owner_uuid)

            if decision_row is None:
                raise MissingApprovalError("Matching review_decision not found for reviewer")
            dec_version_id, dec_draft_id, dec_draft_hash, dec_reviewer_id, dec_decision = decision_row
            if dec_reviewer_id == owner_uuid:
                raise OwnerAutoApprovalError("Owner auto-approval is forbidden")
            if dec_decision != "approved":
                raise MissingApprovalError(
                    f"review_decision is not approved (decision={dec_decision!r})"
                )
            if (
                dec_version_id != version_uuid
                or dec_draft_id != draft_uuid
                or dec_draft_hash != computed_hash
            ):
                raise DraftHashMismatchError(
                    "review_decision does not match (document_version_id, sujet_draft_id, draft_hash)"
                )

            company_name, title, stack_tags, deadline_at, deadline_status, canonical_payload = (
                _extract_publishable_columns(payload_json)
            )

            # Promote quarantine/ -> immutable approved/ (verifying SHA-256) BEFORE inserting sujets.
            if storage_tier == "quarantine":
                approved_key = self._object_store.promote_to_approved(
                    doc_scope_id,
                    version_uuid,
                    storage_key,
                    content_hash,
                )
                updated_ver = conn.execute(
                    """
                    UPDATE public.document_versions
                    SET storage_tier = 'approved',
                        storage_key = %s
                    WHERE id = %s AND storage_tier = 'quarantine'
                    """,
                    (approved_key, version_uuid),
                )
                if updated_ver.rowcount != 1:
                    raise PublicationStateError("Failed to promote document_version storage_tier")
            else:
                expected_approved_key = build_approved_key(version_uuid, content_hash)
                if storage_key != expected_approved_key:
                    raise StorageIntegrityError(
                        "Approved document_version storage_key does not match canonical approved/ path"
                    )
                if not self._object_store.exists(expected_approved_key) or not (
                    self._object_store.verify_hash(expected_approved_key, content_hash)
                ):
                    raise StorageIntegrityError(
                        "Existing approved object is missing or failed SHA-256 integrity verification"
                    )
                approved_key = expected_approved_key

            if draft_status in ("draft", "in_review"):
                conn.execute(
                    """
                    UPDATE public.sujet_drafts
                    SET status = 'approved'
                    WHERE id = %s AND status IN ('draft', 'in_review')
                    """,
                    (draft_uuid,),
                )

            try:
                sujet_id = conn.execute(
                    """
                    INSERT INTO public.sujets
                        (document_version_id, approved_draft_hash, review_decision_id, status,
                         company_name, title, stack_tags, deadline_at, deadline_status, payload_json)
                    VALUES (%s, %s, %s, 'active', %s, %s, %s, %s, %s, %s::jsonb)
                    RETURNING id
                    """,
                    (
                        version_uuid,
                        computed_hash,
                        decision_uuid,
                        company_name,
                        title,
                        stack_tags,
                        deadline_at,
                        deadline_status,
                        json.dumps(canonical_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
                    ),
                ).fetchone()[0]
            except errors.UniqueViolation as exc:
                raise ContradictoryApprovalError(
                    "Sujet already published for this review_decision or (document_version_id, draft_hash)"
                ) from exc

        return PublishedSujetResult(
            sujet_id=sujet_id,
            document_version_id=version_uuid,
            approved_draft_hash=computed_hash,
            review_decision_id=decision_uuid,
            approved_storage_key=approved_key,
            status="active",
        )

    def withdraw_sujet(
        self,
        sujet_id: UUID | str,
        actor_id: UUID | str,
        reason: str,
    ) -> WithdrawalResult:
        """Immediately withdraw a published sujet so it disappears from public_active_sujets."""
        sujet_uuid = parse_owner_uuid(sujet_id, field_name="sujet_id")
        actor_uuid = parse_owner_uuid(actor_id, field_name="actor_id")
        if not isinstance(reason, str) or not reason.strip():
            raise PublicationStateError("Withdrawal reason must be a non-empty string")
        safe_reason = redact_metadata_token(reason, fallback="redacted", max_len=128)

        with self._session_manager.scoped_tx(actor_uuid) as conn:
            row = conn.execute(
                """
                UPDATE public.sujets
                SET status = 'withdrawn',
                    withdrawn_at = pg_catalog.now()
                WHERE id = %s AND status <> 'withdrawn'
                RETURNING status, withdrawn_at
                """,
                (sujet_uuid,),
            ).fetchone()
            if row is None:
                existing = conn.execute(
                    "SELECT status FROM public.sujets WHERE id = %s",
                    (sujet_uuid,),
                ).fetchone()
                if existing is None:
                    raise PublicationStateError("Sujet not found")
                raise PublicationStateError(f"Sujet is already withdrawn (status={existing[0]!r})")

            status, withdrawn_at = row
            still_visible = conn.execute(
                "SELECT count(*) FROM public.public_active_sujets WHERE id = %s",
                (sujet_uuid,),
            ).fetchone()[0]
            if still_visible != 0:
                raise RuntimeError("Withdrawn sujet remained visible in public_active_sujets")

            conn.execute(
                """
                INSERT INTO public.security_audit_log
                    (actor_id, scope_id, purpose, provider, data_class,
                     decision, consent_id, policy_version, reason)
                VALUES (%s, %s, 'sujet_withdraw', 'internal', 'public',
                        'allow', NULL, %s, %s)
                """,
                (actor_uuid, actor_uuid, self._policy_version, safe_reason),
            )

        return WithdrawalResult(
            sujet_id=sujet_uuid,
            status=status,
            withdrawn_at=withdrawn_at,
        )
