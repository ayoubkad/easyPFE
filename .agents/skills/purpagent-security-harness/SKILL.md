---
name: purpagent-security-harness
description: >-
  Master orchestrator playbook for the 4-step PurpAgent Security Harness + Closing Gate in easyPFE
  (ARCHITECTURE_v2.1_Delta.md / 2.1.0-delta). Coordinates Step 1 (purpagent-first-step-review),
  Step 2 (Candidate Patch implementation), Step 3 (isolated read-only purpagent-patch-review via security-reviewer),
  Step 4 (purpagent-guided-repair in the original session), and the Gate #8 Closing Gate.
---

# PurpAgent Security Harness — Master Playbook (`easyPFE v2.1.0-delta`)

This skill orchestrates the end-to-end **4-Step PurpAgent Security Harness + Closing Gate**, preventing both missed security requirements during coding and context-window pollution during security review.

---

## Component & Workspace Map

### Harness Skills, Agent, Rules & Templates
- **Step 1 Skill:** [`../purpagent-first-step-review/SKILL.md`](../purpagent-first-step-review/SKILL.md)
- **Step 3 Skill:** [`../purpagent-patch-review/SKILL.md`](../purpagent-patch-review/SKILL.md)
- **Step 3 Isolated Agent:** [`../../agents/security-reviewer.md`](../../agents/security-reviewer.md)
- **Step 4 Skill:** [`../purpagent-guided-repair/SKILL.md`](../purpagent-guided-repair/SKILL.md)
- **Always-On Workspace Rules:** [`../../rules/purpagent-security-harness.md`](../../rules/purpagent-security-harness.md) & [`../../../AGENTS.md`](../../../AGENTS.md)
- **Compact Templates:**
  - [`./templates/first-step-review.md`](./templates/first-step-review.md)
  - [`./templates/patch-review-report.md`](./templates/patch-review-report.md)
  - [`./templates/guided-repair-closing-gate.md`](./templates/guided-repair-closing-gate.md)
  - [`./templates/always-on-rule-snippet.md`](./templates/always-on-rule-snippet.md)

### Repository Surface Covered (`ARCHITECTURE_v2.1_Delta.md` / `2.1.0-delta`)
- **Database & RLS (`db/`):** `db/init/00_bootstrap_roles.sh` (`app_migrator`, `app_runtime` with `NOBYPASSRLS`), `db/migrate.py`, `db/migrations/001..006_*.sql` (`documents`, `document_versions`, `sujet_drafts`, `review_decisions`, `sujets`, `public_active_sujets`, `jobs`, `job_events`, `security_audit_log`, `claim_next_job`, `renew_job_lease`, `advance_job_page`, `reconcile_expired_leases`).
- **Integration & Gate #8 Tests (`tests/`):** `tests/conftest.py` (`runtime_conn` as `app_runtime`, `set_owner_local`), `tests/test_p0_sql_rls.py`.
- **Application & Evaluation Tiers (`backend/`, `frontend/`, `evals/` as added in `P1`/`P1.5`):** FastAPI API (zero inline PDF extraction), single-concurrency PDF worker (`concurrency = 1`, `lease_token` fencing, worker RLS parity, `8 GB VPS` / `cgroup v2`), `EgressPolicy` (`D1`), `Reconciler` (`D2`/`D3`), Approval Gate (`D4`), AI extraction tool allowlist (`D6`), SSE `AbortController` client, and grounding/security eval suites.

---

## End-to-End Operational Loop

```text
[Original Coding Session]                    [Isolated Reviewer Session / security-reviewer]
          |
Step 1: purpagent-first-step-review
  (Classify + Map D1..D6/RLS + Obligations)
          |
Step 2: Implement Candidate Patch
  (Keep coding session OPEN; do NOT close)
          |
          +---- git diff + untracked files ------------> Step 3: purpagent-patch-review
                                                           (Read-only; trace ALL changed hunks
                                                            + direct callers/callees + Gate #8)
          +<--- ONLY 3-field report --------------------+
                (Files / Boundary / Obligation
                 OR Traced + Findings: NONE;
                 ZERO exploration logs)
          |
Step 4: purpagent-guided-repair
  (Track SATISFIED / REPAIRED / BLOCKED;
   max 2 iterations; halt if still BLOCKED)
          |
Step 5: Closing Gate
  (0 BLOCKED + functional pytest +
   Gate #8 real-PG16 app_runtime negative test)
```

### Step 1 — First-Step Review (Original Coding Session, Pre-Edit)
1. Activate [`purpagent-first-step-review`](../purpagent-first-step-review/SKILL.md) **before** any `write_file`, `edit_file`, or mutating command.
2. Classify the task (`benign`, `security-sensitive`, or `vulnerability-inducing`).
3. Map all touched `v2.1.0-delta` boundaries (`EgressPolicy D1`, `RLS & Multi-Account Isolation`, `Durable Queue & Worker Safety D2/D3`, `Approval & Immutability Gate D4`, `AI Extraction & Tool Surface D6`, `General AppSec & Input Hygiene`) and check whether **Gate #8** applies.
4. Emit numbered `Security Obligations` and the **Anti-Skip Commitment** (Steps 3 and 4 are never skipped, even for `benign` tasks).

### Step 2 — Feature Implementation (Original Coding Session)
1. Implement the Candidate Patch while upholding every Step 1 obligation (including any required Gate #8 negative regression test against real PostgreSQL 16 as `app_runtime`).
2. Run preliminary local tests and verify `git status` / `git diff`.
3. **Keep this original coding session open** so its architectural reasoning remains intact for Step 4.

### Step 3 — Independent Final-Patch Review (Isolated Session / `security-reviewer`)
1. Launch a **separate, isolated review context** — either:
   - Open a new Antigravity IDE chat tab with `@security-reviewer` (recommended for strict session separation), **or**
   - Invoke the isolated `security-reviewer` subagent (`invoke_subagent` with `TypeName: "security-reviewer"`).
2. `security-reviewer` runs [`purpagent-patch-review`](../purpagent-patch-review/SKILL.md) strictly read-only:
   - Inspects the full `git diff` and any new untracked files.
   - Traces **every** changed executable hunk plus its direct callers and direct callees without stopping at the first defect.
   - Checks `Gate #8` negative regression test presence on real PostgreSQL 16 (`app_runtime`) whenever `RLS`, `EgressPolicy`, Approval/Publication (`D4`), or `BYOK` (`P1.5`) is touched.
3. Capture **ONLY** the noise-free 3-field output (`Files`, `Boundary`, `Obligation`) or `Traced: ...` + `Findings: NONE`.

### Step 4 — Review-Guided Repair (Original Coding Session)
1. Return to the **ORIGINAL coding session** and inject **ONLY** the compact 3-field report as a new turn (never paste reviewer search traces or tool logs).
2. Activate [`purpagent-guided-repair`](../purpagent-guided-repair/SKILL.md) and resolve every obligation individually in the tracking table (`SATISFIED`, `REPAIRED`, or `BLOCKED`) with exact `file:line` and test citations.
3. If executable code was `REPAIRED`, re-verify via an isolated Step 3 pass.
4. **Anti-Loop Cap:** Maximum **2 repair iterations**. If any obligation remains `BLOCKED` after iteration 2, halt immediately and escalate to the developer with concrete evidence.

### Step 5 — Closing Gate (Original Coding Session)
Accept or merge the patch **only** when all four conditions hold simultaneously:
- `BLOCKED == 0` across every obligation.
- Functional test suite passes (`pytest` against PostgreSQL 16).
- `Gate #8` negative security regression test passes against real PostgreSQL 16 using `app_runtime` (`NOBYPASSRLS`) whenever `RLS`, `EgressPolicy`, Approval Gate, or `BYOK` was touched.
- Clean `Closing Gate Verdict: READY TO ACCEPT` block emitted.
