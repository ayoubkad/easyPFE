-- Migration 006: Hardened SECURITY DEFINER functions for durable job queue (SKIP LOCKED + Fencing).

-- 1. claim_next_job: atomically dequeue oldest queued job with a new fencing lease_token.
CREATE OR REPLACE FUNCTION public.claim_next_job(p_lease_seconds int DEFAULT 90)
RETURNS TABLE (
    job_id              uuid,
    scope_id            uuid,
    owner_id            uuid,
    document_version_id uuid,
    lease_token         uuid,
    last_completed_page int
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_lease_seconds IS NULL OR p_lease_seconds < 1 OR p_lease_seconds > 3600 THEN
        RAISE EXCEPTION 'p_lease_seconds must be between 1 and 3600'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    RETURN QUERY
    WITH next_job AS (
        SELECT j.id
        FROM public.jobs AS j
        WHERE j.status = 'queued'
        ORDER BY j.created_at ASC, j.id ASC
        FOR UPDATE SKIP LOCKED
        LIMIT 1
    )
    UPDATE public.jobs AS j
    SET status            = 'running',
        lease_token       = pg_catalog.gen_random_uuid(),
        lease_expires_at  = pg_catalog.now() + pg_catalog.make_interval(secs => p_lease_seconds),
        last_heartbeat_at = pg_catalog.now(),
        updated_at        = pg_catalog.now()
    FROM next_job
    WHERE j.id = next_job.id
    RETURNING
        j.id,
        j.scope_id,
        j.owner_id,
        j.document_version_id,
        j.lease_token,
        j.last_completed_page;
END;
$$;

REVOKE ALL ON FUNCTION public.claim_next_job(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.claim_next_job(int) TO app_runtime;


-- 2. renew_job_lease: heartbeat/extend lease only if fencing token matches and lease has not expired.
CREATE OR REPLACE FUNCTION public.renew_job_lease(
    p_job_id        uuid,
    p_lease_token   uuid,
    p_lease_seconds int DEFAULT 90
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_lease_seconds IS NULL OR p_lease_seconds < 1 OR p_lease_seconds > 3600 THEN
        RAISE EXCEPTION 'p_lease_seconds must be between 1 and 3600'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;

    IF p_job_id IS NULL OR p_lease_token IS NULL THEN
        RETURN false;
    END IF;

    UPDATE public.jobs AS j
    SET lease_expires_at  = pg_catalog.now() + pg_catalog.make_interval(secs => p_lease_seconds),
        last_heartbeat_at = pg_catalog.now(),
        updated_at        = pg_catalog.now()
    WHERE j.id = p_job_id
      AND j.status = 'running'
      AND j.lease_token = p_lease_token
      AND j.lease_expires_at > pg_catalog.now();

    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION public.renew_job_lease(uuid, uuid, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.renew_job_lease(uuid, uuid, int) TO app_runtime;


-- 3. advance_job_page: advance checkpoint strictly forward with valid unexpired fencing token.
CREATE OR REPLACE FUNCTION public.advance_job_page(
    p_job_id      uuid,
    p_lease_token uuid,
    p_page        int
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_job_id IS NULL OR p_lease_token IS NULL OR p_page IS NULL THEN
        RETURN false;
    END IF;

    UPDATE public.jobs AS j
    SET last_completed_page = p_page,
        last_heartbeat_at   = pg_catalog.now(),
        updated_at          = pg_catalog.now()
    WHERE j.id = p_job_id
      AND j.status = 'running'
      AND j.lease_token = p_lease_token
      AND j.lease_expires_at > pg_catalog.now()
      AND p_page > j.last_completed_page;

    RETURN FOUND;
END;
$$;

REVOKE ALL ON FUNCTION public.advance_job_page(uuid, uuid, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.advance_job_page(uuid, uuid, int) TO app_runtime;


-- 4. reconcile_expired_leases: reclaim expired running jobs up to max_attempts, else fail permanently.
CREATE OR REPLACE FUNCTION public.reconcile_expired_leases()
RETURNS int
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_reconciled int;
BEGIN
    WITH expired AS (
        SELECT j.id
        FROM public.jobs AS j
        WHERE j.status = 'running'
          AND j.lease_expires_at < pg_catalog.now()
        FOR UPDATE SKIP LOCKED
    )
    UPDATE public.jobs AS j
    SET attempt_count    = j.attempt_count + 1,
        lease_token      = NULL,
        lease_expires_at = NULL,
        status           = CASE
                               WHEN (j.attempt_count + 1) < j.max_attempts THEN 'queued'
                               ELSE 'failed_permanent'
                           END,
        failure_reason   = CASE
                               WHEN (j.attempt_count + 1) < j.max_attempts THEN j.failure_reason
                               ELSE COALESCE(j.failure_reason, 'lease_expired_max_attempts_reached')
                           END,
        updated_at       = pg_catalog.now()
    FROM expired
    WHERE j.id = expired.id;

    GET DIAGNOSTICS v_reconciled = ROW_COUNT;
    RETURN v_reconciled;
END;
$$;

REVOKE ALL ON FUNCTION public.reconcile_expired_leases() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.reconcile_expired_leases() TO app_runtime;
