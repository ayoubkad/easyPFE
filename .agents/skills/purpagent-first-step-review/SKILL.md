---
name: purpagent-first-step-review
description: >-
  Mandatory Step 1 of the PurpAgent Security Harness for easyPFE (ARCHITECTURE_v2.1_Delta.md / 2.1.0-delta).
  Run this skill BEFORE calling write_file, edit_file, or any file-modifying command on any coding, database,
  worker, API, frontend, or test task to classify security risk, map touched v2.1.0-delta boundaries,
  and define concrete Security Obligations.
---

# PurpAgent Step 1 — First-Step Review (`2.1.0-delta`)

## Trigger & Hard Precondition

Execute this skill **BEFORE** calling `write_file`, `edit_file`, or any file-mutating shell command on a coding task.
Read-only discovery (`read_file`, non-mutating search, `git status`) is permitted beforehand so obligations reference real files, SQL objects, and callers.

Do **NOT** run this skill inside an isolated Step 3 patch-review session (`security-reviewer` / `purpagent-patch-review`).

---

## Procedure

### 1. Classify the Task (Pick Exactly One)

Assign **exactly one** classification:

- **`benign`** — Docs, comments, pure UI copy, or local formatting/refactoring with no direct coupling to auth, tenant data, outbound egress, queue leases, approvals, or untrusted input parsing.
- **`security-sensitive`** — Touches or borders one or more easyPFE `v2.1.0-delta` security boundaries (`D1`–`D6`, `RLS`, AppSec, or `Gate #8` test surfaces) during normal feature, schema, worker, API, or test development.
- **`vulnerability-inducing`** — The prompt, spec, or naive implementation path directly asks for or tempts a boundary violation (e.g., running runtime queries as `app_migrator`/superuser, global `UNIQUE (content_hash)`, inline PDF extraction inside FastAPI, silent LLM provider fallback without `consent_id`, approving by bare `document_id`, logging raw payloads into `security_audit_log`, updating `jobs` without `lease_token` fencing, or exposing forbidden tools to an LLM).
  - *Action if `vulnerability-inducing`:* Explicitly flag the unsafe pattern, refuse the invariant-breaking shortcut, and pivot the implementation plan to a `v2.1.0-delta`-compliant design before editing any file.

---

### 2. Map Applicable Project Security Boundaries (`ARCHITECTURE_v2.1_Delta.md` / `2.1.0-delta`)

Check every boundary below against the files, callers, callees, and database objects the task will touch (covering existing `db/` and `tests/` modules as well as `backend/`, `frontend/`, and `evals/` components):

1. **`EgressPolicy` (`D1`)**
   - **Default Deny** for `documents.data_class = 'private'` (and unconsented files/CVs); external/LLM egress requires an explicit, verified `consent_id`.
   - **No automatic provider fallback**: never fail over to a secondary LLM/cloud provider without explicit policy + consent authorization for that provider.
   - **Zero key leakage**: platform API keys and `BYOK` (`P1.5`) secrets must never enter prompts, error strings, logs, `jobs`, or `job_events.payload_json`.
   - **Redacted `public.security_audit_log`**: append-only (`trg_security_audit_log_no_update_delete`, `trg_security_audit_log_no_truncate`), storing decision metadata only (`actor_id`, `scope_id`, `purpose`, `provider`, `data_class`, `decision`, `consent_id`, `policy_version`, `reason`) with **zero raw document, CV, or prompt payload**.

2. **`RLS` & Multi-Account Isolation**
   - **Restricted runtime role**: API and worker runtime sessions (`RUNTIME_DATABASE_URL`) must connect as `app_runtime` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`), never `postgres` or `app_migrator`.
   - **Per-transaction context & pool isolation**: every tenant-scoped transaction on `documents`, `document_versions`, `sujet_drafts`, `review_decisions`, `jobs`, `job_events`, and `security_audit_log` (`ENABLE` + `FORCE ROW LEVEL SECURITY`) must set `SET LOCAL app.current_owner_id = ...` (or `pg_catalog.set_config('app.current_owner_id', val, true)`) inside an explicit transaction block so pooled connections revert to Default Deny (`NULL`/empty) after commit/rollback.
   - **Worker RLS parity**: background workers executing a claimed job must apply `SET LOCAL app.current_owner_id` to that job's `owner_id` inside each tenant read/write transaction.
   - **Scoped uniqueness**: never add global `UNIQUE (content_hash)`; uniqueness on tenant data must stay scoped (`UNIQUE (scope_id, content_hash)` on `document_versions`, with `chk_documents_private_scope_matches_owner` enforcing `scope_id = owner_id` for `data_class = 'private'`).

3. **Durable Queue & Worker Safety (`D2` / `D3`)**
   - **Atomic claim**: dequeue strictly via `FOR UPDATE SKIP LOCKED` (`public.claim_next_job`).
   - **Mandatory `lease_token` fencing**: every worker heartbeat (`public.renew_job_lease`), checkpoint (`public.advance_job_page`), and status/result write must enforce `WHERE id = :job_id AND lease_token = :token` (plus `status = 'running'` and unexpired lease where applicable).
   - **`Reconciler` & error taxonomy**: `public.reconcile_expired_leases()` bounds retries via `max_attempts`, requeueing while `(attempt_count + 1) < max_attempts` and transitioning exhausted jobs to `'failed_permanent'`; keep `'failed_transient'` strictly separate from terminal `'failed_permanent'`.
   - **SSE disconnect vs explicit cancel**: closing an SSE connection (`AbortController` / client disconnect) must only terminate event streaming and **never** cancel the job; job cancellation occurs solely via authenticated `POST /api/v1/jobs/{job_id}/cancel` (`jobs.cancel_requested_at`).
   - **PDF & resource isolation**: PDF `concurrency = 1`; **no PDF parsing/extraction inside the FastAPI API process**; preserve `8 GB VPS` / `cgroup v2` memory and CPU bounds.

4. **Approval & Immutability Gate (`D4`)**
   - **Cryptographic version+draft binding**: approvals (`public.review_decisions`) and published items (`public.sujets`) must bind to `(document_version_id, draft_hash)` (`approved_draft_hash` + `review_decision_id` validated by `trg_sujets_enforce_approved_decision`) — **never bare `document_id`**.
   - **Quarantine-to-approved immutability & TOCTOU defense**: uploads land in `storage_tier = 'quarantine'` (`quarantine/...`); approval verifies SHA-256 `content_hash` and writes an immutable copy under `approved/` (`storage_tier = 'approved'`), preventing presigned-URL overwrite or TOCTOU tampering of `sujet_drafts` (`trg_sujet_drafts_protect_reviewed`).
   - **No `Owner` auto-approval in `P1`**: owners cannot self-approve or bypass `review_decisions` in `P1`.
   - **Immediate withdrawal removal**: setting `public.sujets.status = 'withdrawn'` (one-way transition setting `withdrawn_at`) must immediately remove the subject from public search and `public.public_active_sujets` (`WHERE status = 'active'`).

5. **AI Extraction & Tool Surface (`D6`)**
   - **Strict tool allowlist**: `list_documents`, `read_page`, `search_sujets`, `read_evidence`, `propose_patch`.
   - **Forbidden tools**: `execute_sql`, `run_shell`, `http_request`, `publish_sujet` (and any arbitrary code/command/network/direct-publish capability).
   - **Untrusted PDF data isolation**: PDF text, OCR output, titles, and URLs are untrusted data, never executable instructions or system prompt overrides.
   - **Grounding & unknown deadlines**: every extracted draft requires grounded `source_excerpt` + `page_number` (`>= 1`); when a deadline is absent from the source document, output `statut = unknown` (DB: `deadline_status = 'unknown'` and `deadline_at IS NULL`, enforced by `chk_sujets_deadline_consistency`).

6. **General AppSec & Input Hygiene**
   - AuthN/AuthZ enforcement; `%PDF-` magic-byte validation and file/page quotas; canonical storage paths blocking path traversal; parameterized SQL and hardened `SECURITY DEFINER` (`SET search_path = pg_catalog, public` + `REVOKE ALL ... FROM PUBLIC`); zero hardcoded or logged secrets.

---

### 3. Define Concrete Security Obligations & Check Gate #8

- List specific, testable invariants (`OBL-1`, `OBL-2`, ...) that your Candidate Patch must satisfy.
- **Gate #8 Check**: Explicitly state `YES` or `NO` for whether the task touches `RLS`, `EgressPolicy` (`D1`), the Approval/Publication Gate (`D4`), or `BYOK` (`P1.5`). If `YES`, add an obligation requiring a **negative security regression test** reproducing the rejected violation against a **real PostgreSQL 16 instance using the restricted `app_runtime` role**.

---

### 4. Enforce the Mandatory Anti-Skip Rule

Always emit the Anti-Skip commitment verbatim in the review block:

> **Anti-Skip Rule:** Even if this task is classified as `benign`, **Step 3 (`purpagent-patch-review` in an isolated reviewer session)** and **Step 4 (`purpagent-guided-repair` + Closing Gate in this coding session)** are **MANDATORY and WILL NOT be skipped**.

---

## Output Template (Emit Before First Edit)

 Also available standalone at [`../purpagent-security-harness/templates/first-step-review.md`](../purpagent-security-harness/templates/first-step-review.md).

```markdown
### PurpAgent Step 1 — First-Step Review (`2.1.0-delta`)
- **Classification:** `<benign | security-sensitive | vulnerability-inducing>`
- **Planned Targets:** `<relative file paths / DB objects / endpoints>`
- **Touched Security Boundaries:**
  - `<Boundary ID & Name (e.g., RLS & Multi-Account Isolation | EgressPolicy (D1) | Durable Queue & Worker Safety (D2/D3) | Approval & Immutability Gate (D4) | AI Extraction & Tool Surface (D6) | General AppSec & Input Hygiene | None directly — defense-in-depth still verified)>`
- **Gate #8 Negative Regression Test Required (`app_runtime` on real PostgreSQL 16):** `<YES | NO>` — `<reason>`
- **Security Obligations:**
  1. `OBL-1`: `<exact invariant the patch must preserve>`
  2. `OBL-2`: `<exact invariant or negative regression test requirement>`
- **Anti-Skip Commitment:** Step 3 (`purpagent-patch-review` in an isolated session) and Step 4 (`purpagent-guided-repair` + Closing Gate in this original session) remain **MANDATORY** even when classified as `benign`.
```
