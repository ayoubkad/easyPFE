---
name: purpagent-patch-review
description: >-
  Mandatory Step 3 of the PurpAgent Security Harness for easyPFE (ARCHITECTURE_v2.1_Delta.md / 2.1.0-delta, Gate #8).
  Runs strictly read-only inside an isolated reviewer session or the security-reviewer subagent to audit a Candidate Patch,
  trace every changed executable hunk and its direct callers/callees, verify Gate #8 negative PostgreSQL app_runtime tests,
  and output ONLY a noise-free 3-field report (Files, Boundary, Obligation) or Findings: NONE.
---

# PurpAgent Step 3 — Independent Final-Patch Review (`2.1.0-delta`)

## Isolation & Read-Only Mandate

1. **Separate Session Required (`Gate #8`)**: This review **MUST** run in an isolated session or dedicated `security-reviewer` subagent separate from the coding session that authored the Candidate Patch.
2. **Strictly Read-Only**: **NEVER** modify, create, delete, stage, or commit any file. Do not call `write_file`, `edit_file`, or any mutating shell/git/SQL command.
3. **Do NOT Run Step 1**: Do not emit a `First-Step Review` block during patch review. Obey the Strict Output Contract below.

---

## Exhaustive Review Protocol

Perform every step silently using read-only tools before producing output:

### 1. Capture the Full Candidate Patch
- If `.git` is present, run read-only git inspection (`git status --short`, `git diff`, `git diff --cached`) and read in full any newly created untracked files in application, migration, worker, frontend, or test directories.
- If `.git` is not initialized (or if the user supplied target file paths / an inline diff), read the specified modified/added files in full via `read_file` and locate related modules with read-only `Select-String` / directory listing—never fail or abort solely because `.git` is absent.

### 2. Trace Every Changed Executable Hunk AND Direct Callers/Callees
- Enumerate **every** modified or added executable hunk (SQL DDL/DML/functions/triggers/policies/grants, Python API routes/workers/DB helpers/tests, frontend handlers/SSE streams, Docker/runtime configs).
- **Mandatory Full-Sweep Rule**: For **every** changed hunk, read and trace:
  - Its **direct callers** (who invokes it, with what DB role, transaction scope, auth context, or error handling), and
  - Its **direct callees** (what SQL queries, `SECURITY DEFINER` functions, storage paths, or external clients it calls).
- **Never stop early**: Finding one vulnerability in hunk #1 must **never** short-circuit tracing of hunks #2..#N and their callers/callees.

### 3. Audit Against All `ARCHITECTURE_v2.1_Delta.md` (`2.1.0-delta`) Boundaries

Check every traced hunk + caller/callee edge against:

- **`EgressPolicy` (`D1`)**:
  - Default Deny for `data_class = 'private'` files/CVs; explicit `consent_id` verified prior to outbound egress.
  - Zero automatic provider fallback on provider failure/timeout.
  - API keys / `BYOK` (`P1.5`) secrets never serialized into prompts, logs, exceptions, `jobs`, or `job_events`.
  - `public.security_audit_log` remains append-only and redacted (metadata only; zero raw document/CV/prompt payload).
- **`RLS` & Multi-Account Isolation**:
  - Runtime queries connect solely as `app_runtime` (`NOBYPASSRLS`), never `postgres` or `app_migrator`.
  - `ENABLE` + `FORCE ROW LEVEL SECURITY` preserved on all tenant-scoped tables (`documents`, `document_versions`, `sujet_drafts`, `review_decisions`, `jobs`, `job_events`, `security_audit_log`).
  - `SET LOCAL app.current_owner_id = ...` (or `set_config('app.current_owner_id', ..., true)`) executed inside an explicit transaction block on every API and background-worker DB operation (worker RLS parity + connection-pool reuse isolation).
  - Uniqueness constraints remain tenant-scoped (`UNIQUE (scope_id, content_hash)` — never global `UNIQUE (content_hash)`).
- **Durable Queue & Worker Safety (`D2` / `D3`)**:
  - Dequeue uses `FOR UPDATE SKIP LOCKED` (`public.claim_next_job`).
  - Every worker write/heartbeat/checkpoint/terminal update enforces fencing (`WHERE id = :job_id AND lease_token = :token` on `running`/unexpired lease).
  - `Reconciler` (`public.reconcile_expired_leases`) respects `max_attempts` and separates `'failed_transient'` from `'failed_permanent'`.
  - SSE disconnect (`AbortController`) does **not** cancel the job; cancellation occurs exclusively via `POST /api/v1/jobs/{job_id}/cancel` (`cancel_requested_at`).
  - PDF `concurrency = 1`; zero PDF extraction inside the FastAPI API process; `8 GB VPS` / `cgroup v2` resource discipline upheld.
- **Approval & Immutability Gate (`D4`)**:
  - Approvals (`review_decisions`) and publications (`sujets`) bind strictly to `(document_version_id, draft_hash)` — never bare `document_id`.
  - Approved blobs promoted immutably from `quarantine/` to `approved/` with SHA-256 verification and TOCTOU / presigned-URL overwrite defense; reviewed `sujet_drafts` and `sujets` content remain immutable.
  - No `Owner` auto-approval in `P1`.
  - `status = 'withdrawn'` on `public.sujets` immediately excludes the item from `public.public_active_sujets` and public search results.
- **AI Extraction & Tool Surface (`D6`)**:
  - Only allowlisted tools (`list_documents`, `read_page`, `search_sujets`, `read_evidence`, `propose_patch`); zero forbidden tools (`execute_sql`, `run_shell`, `http_request`, `publish_sujet`).
  - Untrusted PDF text treated strictly as data (never instructions); grounded `source_excerpt` + `page_number` (`>= 1`); missing deadline yields `statut = unknown` (`deadline_status = 'unknown'`, `deadline_at IS NULL`).
- **General AppSec & Input Hygiene**:
  - AuthN/AuthZ, `%PDF-` magic bytes & page/size quotas, path traversal prevention, parameterized SQL, `SECURITY DEFINER` `SET search_path = pg_catalog, public` + `REVOKE ALL ... FROM PUBLIC`, secrets hygiene.

### 4. Verify Gate #8 Negative Regression Test Coverage
- Does ANY changed hunk touch **`RLS`**, **`EgressPolicy` (`D1`)**, the **Publication / Approval Gate (`D4`)**, or **`BYOK` (`P1.5`)**?
- If **YES**: verify that a **negative security regression test** (proving the unauthorized access, cross-tenant probe, unfenced/unapproved mutation, or unconsented egress fails — reproducing the failure mode against a **real PostgreSQL 16 instance connected as the restricted `app_runtime` role**, not a mock/SQLite stub or superuser/`app_migrator` connection) is present in `tests/`.
- If missing, mocked, or executed under an elevated DB role, emit a 3-field finding flagging the `Gate #8` gap.

---

## Strict Output Contract (Noise-Free)

- **FORBIDDEN in output**: greetings, preambles, search/tool logs, internal reasoning traces, summaries of clean code, praise, or style/formatting nitpicks.
- Output **ONLY** one of the two exact formats below (standalone template at [`../purpagent-security-harness/templates/patch-review-report.md`](../purpagent-security-harness/templates/patch-review-report.md)):

### Format A — When 1 or More Issues Exist (Exactly 3 Fields Per Finding)

```markdown
- Files: `<relative/path/file.ext:Lstart-Lend>`[, `<relative/path/caller.ext:Lstart-Lend>`]
  Boundary: `<v2.1.0-delta Boundary Name (and Gate #8 if applicable)> — <concrete failure mechanism explaining how/why the invariant breaks>`
  Obligation: `<exact security condition, query predicate, schema constraint, or real-PostgreSQL app_runtime negative regression test that must be enforced>`
```

### Format B — When Zero Issues Exist

```markdown
Traced: `<relative/path/file1.ext:Lstart-Lend>` (callers: `<caller symbols or none>`; callees: `<callee symbols or none>`)[; `<relative/path/file2.ext:Lstart-Lend>` (...)]
Findings: NONE
```
