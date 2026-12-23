"""psycopg v3 connection pool restricted strictly to the app_runtime role."""

from __future__ import annotations

import psycopg
from psycopg.pq import TransactionStatus
from psycopg_pool import ConnectionPool

from backend.app.config import EXPECTED_RUNTIME_ROLE, Settings, validate_runtime_database_url


class RuntimeRoleVerificationError(RuntimeError):
    """Raised when a pooled database connection does not obey app_runtime least privilege."""


def verify_runtime_role(conn: psycopg.Connection) -> None:
    """Verify current/session user is app_runtime with no elevated PostgreSQL attributes."""
    row = conn.execute(
        """
        SELECT
            current_user,
            session_user,
            r.rolsuper,
            r.rolcreatedb,
            r.rolcreaterole,
            r.rolreplication,
            r.rolbypassrls
        FROM pg_catalog.pg_roles AS r
        WHERE r.rolname = current_user
        """
    ).fetchone()
    if row is None:
        raise RuntimeRoleVerificationError("Unable to inspect current PostgreSQL role")

    current_user, session_user, is_super, is_createdb, is_createrole, is_repl, is_bypassrls = row
    if current_user != EXPECTED_RUNTIME_ROLE or session_user != EXPECTED_RUNTIME_ROLE:
        raise RuntimeRoleVerificationError(
            f"Connection role must be {EXPECTED_RUNTIME_ROLE!r} "
            f"(got current_user={current_user!r}, session_user={session_user!r})"
        )
    if any((is_super, is_createdb, is_createrole, is_repl, is_bypassrls)):
        raise RuntimeRoleVerificationError(
            f"Role {EXPECTED_RUNTIME_ROLE!r} must be NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "NOREPLICATION NOBYPASSRLS"
        )


def _configure_connection(conn: psycopg.Connection) -> None:
    if conn.autocommit:
        raise RuntimeRoleVerificationError("Runtime pool connections must have autocommit=False")
    verify_runtime_role(conn)
    if conn.info.transaction_status != TransactionStatus.IDLE:
        conn.rollback()


def _reset_connection(conn: psycopg.Connection) -> None:
    if conn.closed or conn.broken:
        return
    if conn.info.transaction_status != TransactionStatus.IDLE:
        conn.rollback()


def create_runtime_pool(
    source: Settings | str,
    *,
    min_size: int | None = None,
    max_size: int | None = None,
    timeout: float | None = None,
) -> ConnectionPool:
    """Create and open a psycopg v3 ConnectionPool bound exclusively to app_runtime."""
    if isinstance(source, Settings):
        dsn = validate_runtime_database_url(source.runtime_database_url)
        resolved_min = source.db_pool_min_size if min_size is None else min_size
        resolved_max = source.db_pool_max_size if max_size is None else max_size
        resolved_timeout = source.db_pool_timeout_seconds if timeout is None else timeout
    else:
        dsn = validate_runtime_database_url(source)
        resolved_min = 1 if min_size is None else min_size
        resolved_max = 4 if max_size is None else max_size
        resolved_timeout = 10.0 if timeout is None else timeout

    if resolved_min < 0 or resolved_max < 1 or resolved_min > resolved_max:
        raise ValueError("Invalid pool bounds: require 0 <= min_size <= max_size and max_size >= 1")
    if resolved_timeout <= 0:
        raise ValueError("timeout must be > 0")

    return ConnectionPool(
        conninfo=dsn,
        min_size=resolved_min,
        max_size=resolved_max,
        timeout=resolved_timeout,
        open=True,
        kwargs={"autocommit": False},
        configure=_configure_connection,
        reset=_reset_connection,
    )
