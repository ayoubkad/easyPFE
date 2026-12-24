"""Transaction-scoped PostgreSQL session manager enforcing SET LOCAL RLS isolation."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

import psycopg
from psycopg.pq import TransactionStatus
from psycopg_pool import ConnectionPool


class InvalidOwnerContextError(ValueError):
    """Raised when an owner/actor identifier is missing or not a valid UUID."""


class TransactionBoundaryError(RuntimeError):
    """Raised when attempting to mutate transaction-local RLS context outside a transaction."""


def parse_owner_uuid(owner_id: UUID | str, *, field_name: str = "owner_id") -> UUID:
    """Strictly validate an owner/actor UUID (never coerces booleans, ints, or blanks)."""
    if isinstance(owner_id, UUID):
        return owner_id
    if isinstance(owner_id, str):
        candidate = owner_id.strip()
        if not candidate:
            raise InvalidOwnerContextError(f"{field_name} must not be empty")
        try:
            return UUID(candidate)
        except ValueError as exc:
            raise InvalidOwnerContextError(f"{field_name} must be a valid UUID") from exc
    raise InvalidOwnerContextError(f"{field_name} must be a UUID or canonical UUID string")


def _require_active_transaction(conn: psycopg.Connection) -> None:
    if conn.info.transaction_status != TransactionStatus.INTRANS:
        raise TransactionBoundaryError(
            "app.current_owner_id may only be set inside an active transaction (SET LOCAL)"
        )


def set_owner_local(conn: psycopg.Connection, owner_id: UUID | str) -> UUID:
    """Apply transaction-local app.current_owner_id (equivalent to SET LOCAL, never session SET)."""
    _require_active_transaction(conn)
    owner_uuid = parse_owner_uuid(owner_id)
    conn.execute(
        "SELECT pg_catalog.set_config('app.current_owner_id', %s, true)",
        (str(owner_uuid),),
    )
    return owner_uuid


def clear_owner_local(conn: psycopg.Connection) -> None:
    """Clear app.current_owner_id strictly for the current transaction."""
    _require_active_transaction(conn)
    conn.execute("SELECT pg_catalog.set_config('app.current_owner_id', '', true)")


class SessionManager:
    """Owns the app_runtime pool and exposes only explicit transaction-bounded contexts.

    Never exposes raw connections outside an explicit transaction block.
    """

    def __init__(self, pool: ConnectionPool) -> None:
        self._pool = pool

    @contextmanager
    def scoped_tx(self, owner_id: UUID | str) -> Iterator[psycopg.Connection]:
        """Open a transaction with transaction-local app.current_owner_id set to owner_id."""
        owner_uuid = parse_owner_uuid(owner_id)
        with self._pool.connection() as conn:
            with conn.transaction():
                set_owner_local(conn, owner_uuid)
                yield conn

    @contextmanager
    def public_read_tx(self) -> Iterator[psycopg.Connection]:
        """Open a READ ONLY transaction with no owner context (for public_active_sujets only)."""
        with self._pool.connection() as conn:
            with conn.transaction():
                conn.execute("SET TRANSACTION READ ONLY")
                clear_owner_local(conn)
                yield conn

    @contextmanager
    def audit_deny_tx(self) -> Iterator[psycopg.Connection]:
        """Open a transaction with empty owner context strictly for unauthenticated deny audits.

        RLS on public.security_audit_log permits INSERT only when (actor_id IS NULL AND
        decision = 'deny') under an empty owner context.
        """
        with self._pool.connection() as conn:
            with conn.transaction():
                clear_owner_local(conn)
                yield conn
