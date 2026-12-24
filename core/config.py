"""Runtime configuration for easyPFE P0.2 (least-privilege app_runtime defaults)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from psycopg.conninfo import conninfo_to_dict

EXPECTED_RUNTIME_ROLE = "app_runtime"
FORBIDDEN_RUNTIME_ROLES = frozenset({"postgres", "app_migrator"})
DEFAULT_MAX_PDF_SIZE_BYTES = 25 * 1024 * 1024  # 25 MiB
DEFAULT_EGRESS_POLICY_VERSION = "v2.1.0-delta"
DEFAULT_ALLOWED_EGRESS_PURPOSES = frozenset(
    {
        "public_extraction",
        "private_pdf_ocr",
        "playbook_rag",
        "embedding",
        "reranking",
    }
)


class ConfigurationError(ValueError):
    """Raised when runtime configuration violates P0.2 security invariants."""


def validate_runtime_database_url(dsn: str) -> str:
    """Validate that a PostgreSQL DSN connects strictly as app_runtime.

    Never includes the raw DSN (which may contain credentials) in error messages.
    """
    if not isinstance(dsn, str) or not dsn.strip():
        raise ConfigurationError("RUNTIME_DATABASE_URL must be a non-empty string")

    cleaned = dsn.strip()
    try:
        params = conninfo_to_dict(cleaned)
    except Exception as exc:
        raise ConfigurationError("RUNTIME_DATABASE_URL is not a valid PostgreSQL DSN") from exc

    user = params.get("user")
    if not user:
        raise ConfigurationError(
            f"RUNTIME_DATABASE_URL must explicitly specify user={EXPECTED_RUNTIME_ROLE}"
        )
    if user in FORBIDDEN_RUNTIME_ROLES or user != EXPECTED_RUNTIME_ROLE:
        raise ConfigurationError(
            f"RUNTIME_DATABASE_URL must connect as {EXPECTED_RUNTIME_ROLE!r}, not {user!r}"
        )

    options = str(params.get("options") or "").lower()
    if "current_owner_id" in options or "set role" in options:
        raise ConfigurationError(
            "RUNTIME_DATABASE_URL options must not preset app.current_owner_id or role"
        )

    return cleaned


def _parse_csv_set(raw: str | None) -> frozenset[str]:
    if raw is None or not raw.strip():
        return frozenset()
    return frozenset(item.strip() for item in raw.split(",") if item.strip())


def _parse_pair_set(raw: str | None) -> frozenset[tuple[str, str]]:
    if raw is None or not raw.strip():
        return frozenset()
    pairs: set[tuple[str, str]] = set()
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        if ":" not in token:
            raise ConfigurationError(
                "COMMUNITY_PENDING_ALLOWED_PAIRS entries must use 'purpose:provider' format"
            )
        purpose, provider = token.split(":", 1)
        purpose_clean = purpose.strip()
        provider_clean = provider.strip()
        if not purpose_clean or not provider_clean:
            raise ConfigurationError(
                "COMMUNITY_PENDING_ALLOWED_PAIRS entries must have non-empty purpose and provider"
            )
        pairs.add((purpose_clean, provider_clean))
    return frozenset(pairs)


@dataclass(frozen=True, slots=True)
class Settings:
    """Validated runtime settings for easyPFE P0.2 components."""

    runtime_database_url: str = field(repr=False)
    db_pool_min_size: int = 1
    db_pool_max_size: int = 4
    db_pool_timeout_seconds: float = 10.0
    max_pdf_size_bytes: int = DEFAULT_MAX_PDF_SIZE_BYTES
    egress_policy_version: str = DEFAULT_EGRESS_POLICY_VERSION
    allowed_egress_providers: frozenset[str] = field(default_factory=frozenset)
    allowed_egress_purposes: frozenset[str] = field(
        default_factory=lambda: DEFAULT_ALLOWED_EGRESS_PURPOSES
    )
    community_pending_allowed_pairs: frozenset[tuple[str, str]] = field(
        default_factory=frozenset
    )
    s3_endpoint_url: str | None = None
    s3_bucket: str | None = None
    s3_region: str = "auto"
    s3_access_key_id: str | None = field(default=None, repr=False)
    s3_secret_access_key: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        validate_runtime_database_url(self.runtime_database_url)
        if self.db_pool_min_size < 0:
            raise ConfigurationError("db_pool_min_size must be >= 0")
        if self.db_pool_max_size < 1:
            raise ConfigurationError("db_pool_max_size must be >= 1")
        if self.db_pool_min_size > self.db_pool_max_size:
            raise ConfigurationError("db_pool_min_size must be <= db_pool_max_size")
        if self.db_pool_timeout_seconds <= 0:
            raise ConfigurationError("db_pool_timeout_seconds must be > 0")
        if self.max_pdf_size_bytes < 1:
            raise ConfigurationError("max_pdf_size_bytes must be >= 1")
        if not self.egress_policy_version or not self.egress_policy_version.strip():
            raise ConfigurationError("egress_policy_version must be non-empty")

    @classmethod
    def from_env(cls) -> Settings:
        """Load runtime settings strictly from environment variables (no hardcoded secrets)."""
        dsn = os.environ.get("RUNTIME_DATABASE_URL", "")
        purposes_env = os.environ.get("ALLOWED_EGRESS_PURPOSES")
        purposes = (
            _parse_csv_set(purposes_env)
            if purposes_env is not None
            else DEFAULT_ALLOWED_EGRESS_PURPOSES
        )
        return cls(
            runtime_database_url=dsn,
            db_pool_min_size=int(os.environ.get("DB_POOL_MIN_SIZE", "1")),
            db_pool_max_size=int(os.environ.get("DB_POOL_MAX_SIZE", "4")),
            db_pool_timeout_seconds=float(os.environ.get("DB_POOL_TIMEOUT_SECONDS", "10.0")),
            max_pdf_size_bytes=int(
                os.environ.get("MAX_PDF_SIZE_BYTES", str(DEFAULT_MAX_PDF_SIZE_BYTES))
            ),
            egress_policy_version=os.environ.get(
                "EGRESS_POLICY_VERSION", DEFAULT_EGRESS_POLICY_VERSION
            ).strip(),
            allowed_egress_providers=_parse_csv_set(os.environ.get("ALLOWED_EGRESS_PROVIDERS")),
            allowed_egress_purposes=purposes,
            community_pending_allowed_pairs=_parse_pair_set(
                os.environ.get("COMMUNITY_PENDING_ALLOWED_PAIRS")
            ),
            s3_endpoint_url=os.environ.get("S3_ENDPOINT_URL") or None,
            s3_bucket=os.environ.get("S3_BUCKET") or None,
            s3_region=os.environ.get("S3_REGION", "auto"),
            s3_access_key_id=os.environ.get("AWS_ACCESS_KEY_ID") or None,
            s3_secret_access_key=os.environ.get("AWS_SECRET_ACCESS_KEY") or None,
        )
