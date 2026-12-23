# AGENTS.md — Project Engineering & Security Rules

## 1. Source of Truth & Guiding Principles
- **Authoritative specification:** `ARCHITECTURE_v2.md` as amended by `ARCHITECTURE_v2.1_Delta.md`. In case of conflict, v2.1 prevails.
- **Product golden rule (PDF-First & Resilience):** If all AI services and external collectors go down, students can still search approved `sujets` and moderators can manually enter, review, and publish a subject.
- **Deterministic / probabilistic separation:** Validation, deduplication, expiration dates, permissions, publication, and explainable **Fit Score** calculation remain deterministic code (Python + SQL) — never delegated to an LLM.
- **Phase discipline (`P0 → P3`):** Implement strictly the scope requested for the active phase. Never introduce components from a later phase before passing the current phase's gates.

---

## 2. Target Architecture & Evolutionary Boundaries

### Core Stack
- **Frontend:** Next.js (App Router), TypeScript, TanStack Query. Do not duplicate FastAPI business logic in Next.js Server Actions.
- **API & Streaming:** FastAPI (stateless) + SSE. Never run PDF parsing, OCR, or scraping inside the API request process.
- **Data & Search:** PostgreSQL 16 (`pgvector`, `tsvector`, `pg_trgm`) as the single source of truth (business records, structured search, hybrid search, durable job queue, and SSE events). No separate vector database without measured justification.
- **Object Storage:** Cloudflare R2 / S3 with private buckets, strict `quarantine/` → `approved/` separation (immutable objects), and short-lived pre-signed URLs.
- **Background Queue:** Encapsulated behind `JobRepository`. Native PostgreSQL durable queue (`SELECT ... FOR UPDATE SKIP LOCKED`) by default; a distributed broker is only considered in P3 if load exceeds a single node.
- **Redis:** Strictly reserved for rate limiting, authorized caching, and ephemeral SSE Pub/Sub wakeups (`volatile-lru`, mandatory TTL on cache keys). Never relied on alone for job durability or SSE replay.

### 8 GB VPS Envelope & Offloading Heavy Workloads
- **VPS constraints:** Stay strictly within the 8 GB RAM budget (2 GB safety margin is untouchable), enforced `cgroup v2` / `mem_limit`, calibrated `max_connections` and `work_mem`, and global PDF concurrency fixed to `1` on the 8 GB node.
- **Always off-VPS:** R2/S3, heavy Vision/OCR, full Docling, Langfuse v3 (ClickHouse/MinIO), heavy local rerankers (`bge-reranker-v2-m3`), and any GPU server.

### 3-Tier Admission Control
1. **PDF Concurrency (P0+):** Worker + `cgroup v2` + isolated PyMuPDF subprocess (protects RAM/CPU).
2. **API Quotas (P1+):** FastAPI + provider layer with global budgets covering retries (protects spend and fairness).
3. **Inference Admission Control (P3, if self-hosted):** In front of vLLM / SGLang to protect GPU/KV Cache/TTFT, **never sharing KV Cache prefixes of private content across users**.

---

## 3. Permanent Security & Data Invariants

### Database & Multi-Tenant Isolation (RLS)
- Two distinct PostgreSQL roles are mandatory: `app_migrator` (migrations only) and `app_runtime` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`).
- Every user/tenant-scoped table must enforce both `ENABLE ROW LEVEL SECURITY` **and** `FORCE ROW LEVEL SECURITY`, with both `USING` **and** `WITH CHECK` policies.
- **Default Deny:** Read tenant context exclusively via `NULLIF(current_setting('app.current_owner_id', true), '')::uuid` set via `SET LOCAL` inside each transaction (API **and** Workers). **Session-level `SET` is strictly forbidden.**
- All `UNIQUE` constraints on user documents, versions, and drafts must be scoped by `(scope_id, ...)` to prevent cross-account existence oracles.
- `SECURITY DEFINER` functions (`claim_next_job`, `renew_job_lease`, `advance_job_page`, `reconcile_expired_leases`) must set `SET search_path = pg_catalog, public`, revoke `PUBLIC`, and expose a minimal surface.
- `security_audit_log` is **append-only** for `app_runtime` (`UPDATE` and `DELETE` denied) and must **never** contain raw document payloads or secrets.
- Public query paths must never read private tables, caches, excerpts, or embeddings. Deletion and access revocation must propagate to originals, extracted text, embeddings, caches, and checkpoints.

### Data Egress (`EgressPolicy`) & Secrets
- **Single deterministic guard:** Possessing an API key never equals authorization to export data. Every outbound network call (LLM, Vision/OCR, Embeddings, Reranking, Tracing) must pass through `egress_policy.authorize(...)` in application code before the network request.
- **Authorization matrix by data class:**
  - `public` (approved): send only the minimal required excerpt/page per source and provider policy.
  - `community_pending`: never treated as public; external processing requires explicit authorization, otherwise keep in quarantine / manual review.
  - `private` (private upload / CV): **Default Deny**; allowed only with an explicit `consent_id` bound to the task and provider, with **no automatic fallback** to another provider.
- **Traces & Metrics:** IDs, latencies, token counts, and authorization decisions only (zero raw document content; redact before emission).
- **Secrets & BYOK (P1.5+):** Encrypted at rest with AES-256-GCM (`user_api_keys`) with verification, revocation, Master Key rotation, and disaster recovery. API keys (platform or BYOK) must never be injected into prompts, checkpoints, tool logs, or queue messages.

### Approval Gate, Provenance & Immutability
- Three distinct provenance entities: `Source` → `DocumentVersion` → `Opportunity` (`sujet`). A revised deadline must update the opportunity rather than vanish as a duplicate.
- **Zero writes** to the public `sujets` table without an `approved` `review_decision` bound to the exact `(document_version_id, draft_hash)` pair (canonical SHA-256 hash of publishable fields).
- Approved files are copied to immutable objects under `approved/`; post-approval draft edits or pre-signed URL reuse in `quarantine/` invalidate approval for the new hash and leave the published copy intact.
- Marking a subject `withdrawn` immediately removes it from `public_active_sujets`.
- No auto-approval (including Owner uploads) until calibrated on the Golden Dataset with periodic random audits and rollback capability.

### Durable Queue, Resilience & SSE
- **Single retry ownership (zero retry multiplication):** Worker = timeouts and transient infrastructure errors; Pydantic AI = bounded schema-validation retries; LangGraph (P2+) = genuinely branching/interruptible research workflows only.
- **Fencing Token (`lease_token`):** Every page progress or draft write verifies `WHERE id = :job_id AND lease_token = :token`. If lease renewal fails, cancel local execution immediately before issuing any further external calls.
- **Permanent vs. transient failures:** Corrupted PDFs, invalid Magic Bytes, or page quota violations move directly to `failed_permanent` with zero retries.
- **PDF isolation:** Run `PyMuPDF` in a bounded subprocess so a poison PDF (`SIGKILL` / OOM) never brings down the parent worker or PostgreSQL.
- **Production SSE:** Never put JWTs in SSE URLs (use secure cookies or a `fetch`-based SSE client); browser `AbortController` closes only the stream and never cancels the job (`POST /api/v1/jobs/{job_id}/cancel` required); ordered replay via `(job_id, event_id)` backed by `job_events`; disable reverse-proxy buffering + send heartbeats; stream only sanitized public events (never raw internal state).

---

## 4. AI, RAG, Ingestion & Harness Governance

### Extraction & Tool Surface (P1+)
- **Untrusted data:** Treat all PDFs, screenshots, and web pages as untrusted data (never as executable instructions). Enforce real file-type validation, quarantine, and SSRF protection on pasted URLs.
- **Strict AI tool allowlist:** `list_documents(scope)`, `read_page(document_version_id, page_number)`, `search_sujets(filters)`, `read_evidence(evidence_id)`, `propose_patch(sujet_id, changes)`.
- **Strictly forbidden tools:** `execute_sql`, `run_shell`, generic `http_request`, `publish_sujet`. Models propose (`SujetDraft`) and never publish.
- **Extraction contract:** Return `null` when a field is not explicit; preserve alternative skill groups (`A or B`) without turning them into cumulative requirements; attach `page_number` and exact `source_excerpt` to every critical field; if no deadline is stated, set `deadline_status = unknown` (never assume open).
- **Model routing:** Benchmark empirically (A/B/C/D) on the Golden Dataset before enabling deterministic validator-triggered escalation.

### Search, RAG & Citations (P1 → P3)
- **Separate structured discovery from document RAG:** Filtered opportunity discovery (company, stack, active deadline) queries structured SQL; document questions use RAG.
- **Opportunity-based chunking:** Keep project ID, company heading, page number, tables, and application instructions within the same chunk boundary.
- **Authorization before generation:** Apply permission/RLS filters inside `tsvector` and `pgvector` queries *before* passages reach any model.
- **Backend-enforced citations:** Models select existing evidence IDs validated server-side; return `insufficient_evidence` whenever support is missing.
- **Reranking & External Collectors (P3):** Reranking must prove net gains in recall, citation accuracy, latency, and cost (with fallback to hybrid retrieval on outage). External scrapers remain isolated optional connectors with budget caps and freshness indicators — never core product dependencies.

### Agent Harness & Memory (P2+)
- **Structured tool audit log (separate from performance metrics):** `run_id`, `step_id`, `tool_name`, `scope_id`, `normalized_args_hash`, `result_hash`, `authz_decision`, `policy_version`, `input_tokens`, `output_tokens`, `duration_ms`, `progress_marker`, `stop_reason` (zero raw data or secrets).
- **Anti-Livelock:** Halt immediately (`insufficient_evidence` or `needs_review`) after 2 consecutive iterations of a normalized tool call with no new evidence, or upon hitting step/token/time caps or losing authorization.
- **Hibernation during human-in-the-loop waits:** Release the worker and SSE connection while waiting; place idempotent side effects after resume and permission re-verification.
- **Conservative user memory:** Explicit owner-scoped preferences table (`source`, `verified_at`, `status`). No autonomous Memory Agent; never auto-promote chat summaries into permanent facts.
- **Multi-Agent (P3):** Prohibited unless it delivers a measured gain of at least +5 points on the hidden test set within cost/latency budgets; otherwise stay single-agent.

---

## 5. Mandatory Security Workflow — PurpAgent (Gate #8)

Any change touching `db/migrations/`, RLS, `EgressPolicy`, R2/S3 storage, the approval gate, `jobs`/worker, SSE, AI extraction, tools/RAG, scrapers, or BYOK must follow the 4-step PurpAgent loop:

1. **Session A — Builder (`.agents/skills/purpagent-builder/SKILL.md`):**
   - *Step 1 (First-Step Review):* Output `Classification`, `Boundaries`, and `Obligations` **before any tool call or file edit**.
   - *Step 2 (Candidate Patch):* Implement the requested scope, run real tests, then pause at `CANDIDATE_PATCH_READY`.
2. **Session B — Independent Reviewer (`.agents/skills/purpagent-reviewer/SKILL.md`):**
   - Run in a **separate clean session** in **strict read-only mode**.
   - Output only `NO_FINDINGS` or a numbered list of `Files / Boundary / Obligation` items.
3. **Return to Session A — Repair (Step 4):**
   - Inject only the structured `Files / Boundary / Obligation` list.
   - For each finding: write a **negative test** reproducing the flaw before fixing, apply the fix, rerun the full suite, and report a closure table (`SATISFIED | REPAIRED | BLOCKED`).
4. **Closure gate:** `0 BLOCKED` + `100%` tests passing. Archive Session B's report, the closure table, and raw `pytest -v` output in `docs/gates/<phase>-<step>-review.md`.

---

## 6. Verification, Evals & the 8 Production Readiness Gates

### Testing Rules
- Security, 2-account isolation, and publication gate tests must run against a **real PostgreSQL 16 instance** using **`app_runtime`** (never mocks that bypass RLS, nor `postgres`/`app_migrator` connections for application tests).
- Always include a connection-pool reuse test proving `app.current_owner_id` never leaks across transactions.
- **Golden Dataset (`evals/`):** Split by whole books between dev and hidden test sets; keep the hidden test set strictly outside the agent's workspace and permissions.
- Never claim a task is complete without running verification commands and displaying their actual output.

### The 8 Mandatory Production Readiness Gates
1. **Moroccan Golden Dataset** (≥ 30 subjects, ≥ 20 questions, whole-book dev / hidden test split).
2. **"Internet Off" Test (PDF-First)** (scrapers disabled, then LLM/Vision disabled with manual entry fallback).
3. **2-Account Isolation & `EgressPolicy` Audit** (identical content hash on both accounts, 0 leaks across API/SQL/SSE/cache/citations/logs, re-tested after deletion and connection-pool reuse).
4. **Approval Gate & Immutability Test** (0 public writes before `(version_id, draft_hash)` approval, rejection, double approval, post-approval edit, pre-signed URL reuse, immediate `withdrawn` removal).
5. **Worker Death (Container + `SIGKILL` Subprocess) & SSE Recovery Test** (0 stuck/lost jobs, 0 duplicates, incremental per-page resume, SSE reconnect without spawning a new job).
6. **8 GB Load Benchmark under `cgroup v2`** (0 OOMs, worker within quota, search p95 ≤ 2× baseline, full queue drain after spike).
7. **Cold Backup & Restore Drill** (within RTO ≤ 30 min / RPO ≤ 24 h targets, R2 link integrity, RLS validation, and 2-account isolation re-check).
8. **CI/CD Security Regression Gate** (negative test reproducing the flaw before fix under `app_runtime` + independent PurpAgent review session).

---

## 7. Global Roadmap (P0 → P3)

| Phase | Locked Scope | Exit Criteria |
| --- | --- | --- |
| **P0 — Verified Foundation** | PostgreSQL schema + RLS + roles; segmented R2; `jobs` queue (`SKIP LOCKED` + Lease + Reconciler); `EgressPolicy`; `(version_id, draft_hash)` gate; 8 GB Docker Compose (`cgroup v2`); RTO/RPO targets | Practical pass of P0 gates |
| **P1 — Core Sellable Product** | Opportunity Radar, structured SQL search, explainable Fit Score, book uploads, PyMuPDF + selective Vision under strict contract, side-by-side review UI, resumable SSE, bounded platform quotas | Verified accuracy on Golden Dataset, PDF-First autonomy, Gate #8 |
| **P1.5 — BYOK & Advanced Routing** | AES-256-GCM key storage (`user_api_keys`), verification, revocation, Master Key rotation, key disaster recovery, validator-driven model escalation | Dedicated key / egress / cost tests passing |
| **P2 — Playbook & Hybrid RAG** | Single-agent Playbook (authorized retrieval + verified citations), anti-Livelock, conservative memory, `pgvector` + RRF evaluation, LangGraph only if branching/interrupts justify it | Evidence, abstention, anti-Livelock, and resume tests passing |
| **P3 — Scale & Extensions** | Benchmarked reranker, isolated optional scrapers, browser extension, off-VPS Langfuse v3, Multi-Agent only if ≥ +5 pts measured gain on hidden test set | Measured gain justifying cost and complexity |
