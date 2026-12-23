"""Canonical publishable draft hashing (SHA-256 over deterministic UTF-8 NFC JSON)."""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any

PUBLISHABLE_FIELDS: tuple[str, ...] = (
    "company_name",
    "title",
    "description",
    "stack_tags",
    "alternative_skill_groups",
    "deadline_at",
    "deadline_status",
    "apply_contact",
    "page_number",
    "source_excerpt",
)

_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _normalize_deadline_string(value: str) -> str | None:
    if not value:
        return None
    if _DATE_ONLY_RE.match(value):
        return date.fromisoformat(value).isoformat()
    candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    dt = datetime.fromisoformat(candidate)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat()


def _normalize_value(value: Any, *, field_name: str | None = None) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite float values cannot be canonically hashed")
        return value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError("Non-finite Decimal values cannot be canonically hashed")
        return str(value.normalize())
    if isinstance(value, datetime):
        dt = value.astimezone(timezone.utc) if value.tzinfo is not None else value
        return dt.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, str):
        normalized = unicodedata.normalize("NFC", value.strip())
        if field_name == "deadline_at":
            return _normalize_deadline_string(normalized)
        return normalized
    if isinstance(value, Mapping):
        normalized_map: dict[str, Any] = {}
        for raw_key, raw_val in value.items():
            if not isinstance(raw_key, str):
                raise TypeError("Mapping keys in publishable draft fields must be strings")
            norm_key = unicodedata.normalize("NFC", raw_key.strip())
            if norm_key in normalized_map:
                raise ValueError(f"Duplicate key after Unicode/whitespace normalization: {norm_key!r}")
            normalized_map[norm_key] = _normalize_value(raw_val)
        return {k: normalized_map[k] for k in sorted(normalized_map)}
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray, memoryview)):
        return [_normalize_value(item) for item in value]
    raise TypeError(f"Unsupported type in publishable draft payload: {type(value).__name__}")


def canonicalize_draft_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Extract and normalize ONLY the 10 publishable fields; drop volatile metadata."""
    if not isinstance(payload, Mapping):
        raise TypeError("Draft payload must be a mapping")
    return {
        field_name: _normalize_value(payload.get(field_name), field_name=field_name)
        for field_name in PUBLISHABLE_FIELDS
    }


def compute_draft_hash(payload: Mapping[str, Any]) -> str:
    """Compute lowercase SHA-256 hex digest of the canonicalized publishable draft fields."""
    canonical = canonicalize_draft_payload(payload)
    serialized = json.dumps(
        canonical,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()
