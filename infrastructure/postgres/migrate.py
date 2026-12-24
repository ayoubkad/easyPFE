#!/usr/bin/env python3
"""Minimal, idempotent SQL migration runner for easyPFE P0 (runs as app_migrator)."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

import psycopg

DEFAULT_MIGRATOR_URL = "postgresql://app_migrator:localdev_migrator_pw@127.0.0.1:5432/easypfe"
MIGRATIONS_DIR = Path(__file__).resolve().parents[2] / "migrations"


def ensure_migrations_table(conn: psycopg.Connection) -> None:
    with conn.transaction():
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS public.schema_migrations (
                version    text        PRIMARY KEY,
                checksum   text        NOT NULL,
                applied_at timestamptz NOT NULL DEFAULT pg_catalog.now()
            )
            """
        )
        conn.execute("REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC, app_runtime")


def apply_migrations(database_url: str, migrations_dir: Path = MIGRATIONS_DIR) -> list[str]:
    sql_files = sorted(migrations_dir.glob("*.sql"))
    if not sql_files:
        raise RuntimeError(f"No .sql migration files found in {migrations_dir}")

    applied_now: list[str] = []

    with psycopg.connect(database_url, autocommit=False) as conn:
        ensure_migrations_table(conn)

        with conn.transaction():
            rows = conn.execute(
                "SELECT version, checksum FROM public.schema_migrations ORDER BY version"
            ).fetchall()
            already_applied = {version: checksum for version, checksum in rows}

        for sql_file in sql_files:
            version = sql_file.name
            content = sql_file.read_text(encoding="utf-8")
            checksum = hashlib.sha256(content.encode("utf-8")).hexdigest()

            if version in already_applied:
                if already_applied[version] != checksum:
                    raise RuntimeError(
                        f"Migration checksum mismatch for {version}: "
                        f"db={already_applied[version]} file={checksum}"
                    )
                continue

            with conn.transaction():
                conn.execute(content)
                conn.execute(
                    "INSERT INTO public.schema_migrations (version, checksum) VALUES (%s, %s)",
                    (version, checksum),
                )
            applied_now.append(version)

    return applied_now


def main() -> int:
    database_url = os.environ.get("MIGRATOR_DATABASE_URL", DEFAULT_MIGRATOR_URL)
    applied = apply_migrations(database_url)
    if applied:
        for version in applied:
            print(f"applied: {version}")
    else:
        print("no pending migrations (all checksums verified)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
