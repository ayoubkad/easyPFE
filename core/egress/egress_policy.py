"""Deterministic EgressPolicy guard, secret redaction, and append-only audit writer."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Generic, Literal, Protocol, TypeVar
from uuid import UUID

from core.config import DEFAULT_ALLOWED_EGRESS_PURPOSES, DEFAULT_EGRESS_POLICY_VERSION
from infrastructure.postgres.session import InvalidOwnerContextError, SessionManager, parse_owner_uuid

logger = logging.getLogger("easypfe.security.egress_policy")

VALID_DATA_CLASSES = frozenset({"public", "community_pending", "private"})
_MAX_SCAN_DEPTH = 16
_MAX_AUDIT_TEXT_LEN = 128

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"postgres(?:ql)?://[^:\s/]+:[^@\s]+@", re.IGNORECASE),
    re.compile(
        r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret|password|byok[_-]?key)\s*[:=]\s*\S+",
        re.IGNORECASE,
    ),
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def contains_secret_pattern(value: object, *, _depth: int = 0) -> bool:
    """Return True if any string key or value matches known API key/secret patterns."""
    if _depth > _MAX_SCAN_DEPTH:
        return True
    if value is None or isinstance(value, (bool, int, float, UUID)):
        return False
    if isinstance(value, bytes):
        try:
            text = value.decode("utf-8", errors="ignore")
        except Exception:
            return True
        return any(pattern.search(text) for pattern in _SECRET_PATTERNS)
    if isinstance(value, str):
        return any(pattern.search(value) for pattern in _SECRET_PATTERNS)
    if isinstance(value, Mapping):
        return any(
            contains_secret_pattern(k, _depth=_depth + 1)
            or contains_secret_pattern(v, _depth=_depth + 1)
            for k, v in value.items()
        )
    if isinstance(value, (Sequence, set, frozenset)):
        return any(contains_secret_pattern(item, _depth=_depth + 1) for item in value)
    return False


def redact_metadata_token(
    value: object,
    *,
    fallback: str = "redacted",
    max_len: int = _MAX_AUDIT_TEXT_LEN,
) -> str:
    """Sanitize a short audit metadata token, replacing secrets/blanks with fallback."""
    if not isinstance(value, str):
        return fallback
    cleaned = _CONTROL_CHARS_RE.sub(" ", value).strip()
    if not cleaned:
        return fallback
    if contains_secret_pattern(cleaned):
        return fallback
    return cleaned[:max_len]


@dataclass(frozen=True, slots=True)
class ConsentRecord:
    """Explicit consent record bound to actor, scope, purpose, and single provider."""

    consent_id: UUID
    actor_id: UUID
    scope_id: UUID
    purpose: str
    provider: str
    revoked: bool = False
    expires_at: datetime | None = None


class ConsentRepository(Protocol):
    """Lookup interface for explicit egress consent records."""

    def get_consent(self, consent_id: UUID) -> ConsentRecord | None: ...


class InMemoryConsentStore:
    """Fail-closed in-memory consent store for P0.2 tests and local policy verification."""

    def __init__(self) -> None:
        self._records: dict[UUID, ConsentRecord] = {}

    def register(self, record: ConsentRecord) -> None:
        if not isinstance(record, ConsentRecord):
            raise TypeError("record must be a ConsentRecord")
        self._records[record.consent_id] = record

    def revoke(self, consent_id: UUID) -> None:
        existing = self._records.get(consent_id)
        if existing is None:
            return
        self._records[consent_id] = ConsentRecord(
            consent_id=existing.consent_id,
            actor_id=existing.actor_id,
            scope_id=existing.scope_id,
            purpose=existing.purpose,
            provider=existing.provider,
            revoked=True,
            expires_at=existing.expires_at,
        )

    def get_consent(self, consent_id: UUID) -> ConsentRecord | None:
        return self._records.get(consent_id)


@dataclass(frozen=True, slots=True)
class EgressDecision:
    """Immutable authorization outcome persisted to public.security_audit_log."""

    allowed: bool
    decision: Literal["allow", "deny"]
    actor_id: UUID | None
    scope_id: UUID | None
    purpose: str
    provider: str
    data_class: str
    consent_id: UUID | None
    policy_version: str
    reason: str
    audit_id: UUID | None


class EgressDeniedError(PermissionError):
    """Raised by EgressGuardedClient when EgressPolicy denies an outbound call."""

    def __init__(self, decision: EgressDecision) -> None:
        self.decision = decision
        super().__init__(
            f"Egress denied for provider={decision.provider!r} "
            f"purpose={decision.purpose!r} data_class={decision.data_class!r} "
            f"reason={decision.reason!r}"
        )


def _try_parse_optional_uuid(value: object, field_name: str) -> tuple[UUID | None, str | None]:
    if value is None:
        return None, None
    try:
        return parse_owner_uuid(value, field_name=field_name), None  # type: ignore[arg-type]
    except InvalidOwnerContextError:
        return None, f"invalid_{field_name}"


class EgressPolicy:
    """Single deterministic outbound egress guard backed by public.security_audit_log."""

    def __init__(
        self,
        session_manager: SessionManager,
        *,
        allowed_providers: frozenset[str] = frozenset(),
        allowed_purposes: frozenset[str] = DEFAULT_ALLOWED_EGRESS_PURPOSES,
        community_pending_allowed_pairs: frozenset[tuple[str, str]] = frozenset(),
        consent_store: ConsentRepository | None = None,
        policy_version: str = DEFAULT_EGRESS_POLICY_VERSION,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not policy_version or not policy_version.strip():
            raise ValueError("policy_version must be non-empty")
        self._session_manager = session_manager
        self._allowed_providers = frozenset(allowed_providers)
        self._allowed_purposes = frozenset(allowed_purposes)
        self._community_pending_allowed_pairs = frozenset(community_pending_allowed_pairs)
        self._consent_store: ConsentRepository = (
            consent_store if consent_store is not None else InMemoryConsentStore()
        )
        self._policy_version = policy_version.strip()
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(timezone.utc))

    def _validate_consent(
        self,
        *,
        consent_id: UUID,
        actor_id: UUID,
        scope_id: UUID,
        purpose: str,
        provider: str,
    ) -> str | None:
        record = self._consent_store.get_consent(consent_id)
        if record is None:
            return "consent_not_found"
        if record.revoked:
            return "consent_revoked"
        if record.expires_at is not None:
            expires_at = record.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            now = self._clock()
            if now.tzinfo is None:
                now = now.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                return "consent_expired"
        if record.actor_id != actor_id:
            return "consent_actor_mismatch"
        if record.scope_id != scope_id:
            return "consent_scope_mismatch"
        if record.purpose != purpose:
            return "consent_purpose_mismatch"
        if record.provider != provider:
            return "consent_provider_mismatch"
        return None

    def _persist_audit(
        self,
        *,
        actor_id: UUID | None,
        scope_id: UUID | None,
        purpose: str,
        provider: str,
        data_class: str,
        decision: Literal["allow", "deny"],
        consent_id: UUID | None,
        reason: str,
    ) -> UUID | None:
        safe_purpose = redact_metadata_token(purpose, fallback="redacted")
        safe_provider = redact_metadata_token(provider, fallback="redacted")
        safe_reason = redact_metadata_token(reason, fallback="redacted")
        safe_data_class = data_class if data_class in VALID_DATA_CLASSES else "private"

        audit_id: UUID | None = None
        if actor_id is not None:
            with self._session_manager.scoped_tx(actor_id) as conn:
                row = conn.execute(
                    """
                    INSERT INTO public.security_audit_log
                        (actor_id, scope_id, purpose, provider, data_class,
                         decision, consent_id, policy_version, reason)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        actor_id,
                        scope_id,
                        safe_purpose,
                        safe_provider,
                        safe_data_class,
                        decision,
                        consent_id,
                        self._policy_version,
                        safe_reason,
                    ),
                ).fetchone()
                audit_id = row[0] if row is not None else None
        else:
            if decision != "deny":
                raise RuntimeError("Unauthenticated egress decision must always be 'deny'")
            # RLS forbids SELECT on actor_id IS NULL rows, so never use RETURNING id here.
            with self._session_manager.audit_deny_tx() as conn:
                conn.execute(
                    """
                    INSERT INTO public.security_audit_log
                        (actor_id, scope_id, purpose, provider, data_class,
                         decision, consent_id, policy_version, reason)
                    VALUES (NULL, %s, %s, %s, %s, 'deny', %s, %s, %s)
                    """,
                    (
                        scope_id,
                        safe_purpose,
                        safe_provider,
                        safe_data_class,
                        consent_id,
                        self._policy_version,
                        safe_reason,
                    ),
                )

        # Log metadata identifiers and policy outcome only; never payloads, prompts, or secrets.
        logger.info(
            "egress_decision=%s actor_id=%s scope_id=%s purpose=%s provider=%s "
            "data_class=%s consent_id=%s policy_version=%s reason=%s audit_id=%s",
            decision,
            actor_id,
            scope_id,
            safe_purpose,
            safe_provider,
            safe_data_class,
            consent_id,
            self._policy_version,
            safe_reason,
            audit_id,
        )
        return audit_id

    def _finish(
        self,
        *,
        allowed: bool,
        actor_id: UUID | None,
        scope_id: UUID | None,
        purpose: str,
        provider: str,
        data_class: str,
        consent_id: UUID | None,
        reason: str,
    ) -> EgressDecision:
        decision_label: Literal["allow", "deny"] = "allow" if allowed else "deny"
        safe_purpose = redact_metadata_token(purpose, fallback="redacted")
        safe_provider = redact_metadata_token(provider, fallback="redacted")
        safe_data_class = data_class if data_class in VALID_DATA_CLASSES else "private"
        safe_reason = redact_metadata_token(reason, fallback="redacted")

        audit_id = self._persist_audit(
            actor_id=actor_id,
            scope_id=scope_id,
            purpose=safe_purpose,
            provider=safe_provider,
            data_class=safe_data_class,
            decision=decision_label,
            consent_id=consent_id,
            reason=safe_reason,
        )
        return EgressDecision(
            allowed=allowed,
            decision=decision_label,
            actor_id=actor_id,
            scope_id=scope_id,
            purpose=safe_purpose,
            provider=safe_provider,
            data_class=safe_data_class,
            consent_id=consent_id,
            policy_version=self._policy_version,
            reason=safe_reason,
            audit_id=audit_id,
        )

    def authorize(
        self,
        *,
        actor_id: UUID | str | None,
        scope_id: UUID | str | None,
        purpose: str,
        provider: str,
        data_class: str,
        consent_id: UUID | str | None = None,
        metadata: Mapping[str, object] | None = None,
    ) -> EgressDecision:
        """Deterministically authorize or deny an outbound request and audit the decision."""
        raw_actor, actor_err = _try_parse_optional_uuid(actor_id, "actor_id")
        raw_scope, scope_err = _try_parse_optional_uuid(scope_id, "scope_id")
        raw_consent, consent_err = _try_parse_optional_uuid(consent_id, "consent_id")

        # 1. Secret/API-key detection across metadata & identifier inputs triggers immediate deny.
        secret_found = (
            contains_secret_pattern(purpose)
            or contains_secret_pattern(provider)
            or contains_secret_pattern(data_class)
            or (actor_id is not None and contains_secret_pattern(actor_id))
            or (scope_id is not None and contains_secret_pattern(scope_id))
            or (consent_id is not None and contains_secret_pattern(consent_id))
            or (metadata is not None and contains_secret_pattern(metadata))
        )
        if secret_found:
            return self._finish(
                allowed=False,
                actor_id=raw_actor,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=raw_consent,
                reason="secret_pattern_detected",
            )

        # 2. Validate actor, scope, consent identifiers and core enum/allowlists.
        if actor_id is None:
            return self._finish(
                allowed=False,
                actor_id=None,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=raw_consent,
                reason="missing_actor_id",
            )
        if actor_err is not None or raw_actor is None:
            return self._finish(
                allowed=False,
                actor_id=None,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=raw_consent,
                reason=actor_err or "invalid_actor_id",
            )
        if scope_err is not None:
            return self._finish(
                allowed=False,
                actor_id=raw_actor,
                scope_id=None,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=raw_consent,
                reason=scope_err,
            )
        if consent_err is not None:
            return self._finish(
                allowed=False,
                actor_id=raw_actor,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=None,
                reason=consent_err,
            )
        if data_class not in VALID_DATA_CLASSES:
            return self._finish(
                allowed=False,
                actor_id=raw_actor,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=raw_consent,
                reason="invalid_data_class",
            )
        if not isinstance(purpose, str) or purpose not in self._allowed_purposes:
            return self._finish(
                allowed=False,
                actor_id=raw_actor,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=raw_consent,
                reason="purpose_not_allowed",
            )
        if not isinstance(provider, str) or provider not in self._allowed_providers:
            return self._finish(
                allowed=False,
                actor_id=raw_actor,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=raw_consent,
                reason="provider_not_allowlisted",
            )

        # 3. Deterministic data-class authorization matrix (zero automatic provider fallback).
        if data_class == "private":
            if raw_scope is None:
                return self._finish(
                    allowed=False,
                    actor_id=raw_actor,
                    scope_id=None,
                    purpose=purpose,
                    provider=provider,
                    data_class=data_class,
                    consent_id=raw_consent,
                    reason="missing_scope_id",
                )
            if raw_scope != raw_actor:
                return self._finish(
                    allowed=False,
                    actor_id=raw_actor,
                    scope_id=raw_scope,
                    purpose=purpose,
                    provider=provider,
                    data_class=data_class,
                    consent_id=raw_consent,
                    reason="private_scope_owner_mismatch",
                )
            if raw_consent is None:
                return self._finish(
                    allowed=False,
                    actor_id=raw_actor,
                    scope_id=raw_scope,
                    purpose=purpose,
                    provider=provider,
                    data_class=data_class,
                    consent_id=None,
                    reason="missing_consent_id",
                )
            consent_failure = self._validate_consent(
                consent_id=raw_consent,
                actor_id=raw_actor,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
            )
            if consent_failure is not None:
                return self._finish(
                    allowed=False,
                    actor_id=raw_actor,
                    scope_id=raw_scope,
                    purpose=purpose,
                    provider=provider,
                    data_class=data_class,
                    consent_id=raw_consent,
                    reason=consent_failure,
                )
            return self._finish(
                allowed=True,
                actor_id=raw_actor,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=raw_consent,
                reason="private_consent_verified",
            )

        if data_class == "community_pending":
            if raw_scope is None:
                return self._finish(
                    allowed=False,
                    actor_id=raw_actor,
                    scope_id=None,
                    purpose=purpose,
                    provider=provider,
                    data_class=data_class,
                    consent_id=raw_consent,
                    reason="missing_scope_id",
                )
            if raw_consent is not None:
                consent_failure = self._validate_consent(
                    consent_id=raw_consent,
                    actor_id=raw_actor,
                    scope_id=raw_scope,
                    purpose=purpose,
                    provider=provider,
                )
                if consent_failure is not None:
                    return self._finish(
                        allowed=False,
                        actor_id=raw_actor,
                        scope_id=raw_scope,
                        purpose=purpose,
                        provider=provider,
                        data_class=data_class,
                        consent_id=raw_consent,
                        reason=consent_failure,
                    )
                return self._finish(
                    allowed=True,
                    actor_id=raw_actor,
                    scope_id=raw_scope,
                    purpose=purpose,
                    provider=provider,
                    data_class=data_class,
                    consent_id=raw_consent,
                    reason="community_pending_consent_verified",
                )
            if (purpose, provider) in self._community_pending_allowed_pairs:
                return self._finish(
                    allowed=True,
                    actor_id=raw_actor,
                    scope_id=raw_scope,
                    purpose=purpose,
                    provider=provider,
                    data_class=data_class,
                    consent_id=None,
                    reason="community_pending_policy_allowlisted",
                )
            return self._finish(
                allowed=False,
                actor_id=raw_actor,
                scope_id=raw_scope,
                purpose=purpose,
                provider=provider,
                data_class=data_class,
                consent_id=None,
                reason="community_pending_requires_manual_review",
            )

        # data_class == "public"
        return self._finish(
            allowed=True,
            actor_id=raw_actor,
            scope_id=raw_scope,
            purpose=purpose,
            provider=provider,
            data_class=data_class,
            consent_id=raw_consent,
            reason="public_allowlisted",
        )


T = TypeVar("T")
R = TypeVar("R")


@dataclass
class MockOutboundProvider:
    """Deterministic outbound provider double for tests (never logs payloads)."""

    provider_name: str
    call_count: int = 0
    _responses: list[Any] = field(default_factory=list, repr=False)

    def invoke(self, _payload: Any) -> dict[str, Any]:
        self.call_count += 1
        return {"provider": self.provider_name, "status": "ok", "call_number": self.call_count}


class EgressGuardedClient(Generic[T, R]):
    """Wraps a single outbound provider callable behind mandatory EgressPolicy.authorize()."""

    def __init__(
        self,
        policy: EgressPolicy,
        *,
        provider_name: str,
        provider_fn: Callable[[T], R],
    ) -> None:
        if not isinstance(provider_name, str) or not provider_name.strip():
            raise ValueError("provider_name must be non-empty")
        if contains_secret_pattern(provider_name):
            raise ValueError("provider_name must not contain secret material")
        self._policy = policy
        self._provider_name = provider_name
        self._provider_fn = provider_fn

    @property
    def provider_name(self) -> str:
        return self._provider_name

    def call(
        self,
        *,
        actor_id: UUID | str | None,
        scope_id: UUID | str | None,
        purpose: str,
        data_class: str,
        payload: T,
        consent_id: UUID | str | None = None,
        metadata: Mapping[str, object] | None = None,
    ) -> R:
        """Authorize via EgressPolicy before invoking the wrapped provider (no fallback)."""
        decision = self._policy.authorize(
            actor_id=actor_id,
            scope_id=scope_id,
            purpose=purpose,
            provider=self._provider_name,
            data_class=data_class,
            consent_id=consent_id,
            metadata=metadata,
        )
        if not decision.allowed:
            raise EgressDeniedError(decision)
        return self._provider_fn(payload)
