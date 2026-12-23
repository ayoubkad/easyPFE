-- Migration 001: Verify PostgreSQL 16+, least-privilege roles, and shared trigger helper.
-- Note: PostgreSQL 16 provides pg_catalog.gen_random_uuid() built-in, so no superuser extension is required.

DO $$
DECLARE
    v_role RECORD;
BEGIN
    IF pg_catalog.current_setting('server_version_num')::int < 160000 THEN
        RAISE EXCEPTION 'PostgreSQL 16+ is required (current server_version_num=%)',
            pg_catalog.current_setting('server_version_num');
    END IF;

    -- Verify app_migrator exists and has no elevated cluster privileges.
    SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
    INTO v_role
    FROM pg_catalog.pg_roles
    WHERE rolname = 'app_migrator';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Required role app_migrator does not exist (run db/init/00_bootstrap_roles.sh first)';
    END IF;

    IF v_role.rolsuper OR v_role.rolcreatedb OR v_role.rolcreaterole
       OR v_role.rolreplication OR v_role.rolbypassrls THEN
        RAISE EXCEPTION 'Role app_migrator must be NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS';
    END IF;

    -- Verify app_runtime exists and obeys strict least-privilege invariants.
    SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
    INTO v_role
    FROM pg_catalog.pg_roles
    WHERE rolname = 'app_runtime';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Required role app_runtime does not exist (run db/init/00_bootstrap_roles.sh first)';
    END IF;

    IF v_role.rolsuper OR v_role.rolcreatedb OR v_role.rolcreaterole
       OR v_role.rolreplication OR v_role.rolbypassrls THEN
        RAISE EXCEPTION 'Role app_runtime must be NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    NEW.updated_at := pg_catalog.now();
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.set_updated_at() FROM PUBLIC;
