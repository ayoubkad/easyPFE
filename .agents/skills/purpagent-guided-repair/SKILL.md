---
name: purpagent-guided-repair
description: >-
  Mandatory Step 4 and Closing Gate of the PurpAgent Security Harness for easyPFE (ARCHITECTURE_v2.1_Delta.md / 2.1.0-delta).
  Runs inside the ORIGINAL coding agent session using ONLY the compact 3-field patch-review report (Files, Boundary, Obligation),
  tracks every obligation as SATISFIED, REPAIRED, or BLOCKED, enforces real-PostgreSQL app_runtime Gate #8 regression tests,
  and halts after 2 blocked iterations.
---

# PurpAgent Step 4 — Review-Guided Repair & Closing Gate (`2.1.0-delta`)

## Session & Context Hygiene Rules

1. **Run in the ORIGINAL Coding Session**: Execute this skill inside the exact coding agent session that performed Step 1 (`purpagent-first-step-review`) and Step 2 (implementation), preserving architectural intent and design rationale.
2. **Strict Context Hygiene (3-Field Input Only)**:
   - Accept **ONLY** the compact 3-field report (`Files`, `Boundary`, `Obligation`) — or the concise `Traced: ...` / `Findings: NONE` confirmation — from Step 3 (`purpagent-patch-review`).
   - **NEVER** paste, import, or read the reviewer session's verbose search logs, tool call transcripts, or internal reasoning trace into the coding session. If raw logs were accidentally included, strip and ignore everything except the 3-field findings before starting repairs.

---

## Repair & Obligation Resolution Protocol

### 1. Track Iteration Count (Anti-Loop Cap = 2)
- Label the current pass `Repair Iteration: 1 of 2` (or `2 of 2` if re-review returned remaining/new findings).
- **Anti-Loop Safeguard**: If the **same obligation** remains `BLOCKED` or fails verification after **2 repair iterations**, **STOP IMMEDIATELY**. Do not start a 3rd repair attempt; escalate cleanly to the developer with concrete code/test evidence and the exact blocking decision required.

### 2. Resolve Every Reviewer Obligation Individually
For **each** finding in the Step 3 report, inspect the cited `Files` (and affected callers/callees), apply minimal root-cause fixes + tests if needed, and assign **exactly one** status in the Obligation Tracking Table:

- **`SATISFIED`** — Already upheld without code edits. Must be proven with concrete evidence (`<relative/file.ext:Lstart-Lend>` and/or passing test name + command output). Assertions without file/test citations are invalid.
- **`REPAIRED`** — Code, SQL migration/function, or Gate #8 negative test updated to enforce the obligation. Must cite the exact change, modified `<relative/file.ext:Lstart-Lend>`, and passing verification test.
- **`BLOCKED`** — Cannot be resolved cleanly within current constraints. Must state the exact technical blocker, missing schema/API contract, or product/security decision needed.

*(If Step 3 returned `Findings: NONE`, record a single summary row confirming `0` reviewer findings and proceed directly to the Closing Gate test checks.)*

### 3. Re-Review Modified Code When Applicable
- Whenever `REPAIRED` changes touch executable production/SQL hunks (not merely comments), re-run an isolated Step 3 (`purpagent-patch-review`) check on the updated `git diff` (within the 2-iteration cap) to confirm the fix introduced zero regressions.

---

## Mandatory Acceptance / Closing Gate

A task **MUST NOT** be marked complete, committed, or accepted unless **ALL** Closing Gate checks pass:

1. **Zero `BLOCKED` Items**: `BLOCKED count == 0`. Even a single `BLOCKED` row fails the gate.
2. **Step 1 & Step 3 Obligations Preserved**: Both initial Step 1 obligations and all Step 3 reviewer obligations are `SATISFIED` or `REPAIRED`.
3. **Functional Test Suite Passing**: Run the relevant `pytest` / functional test suite (e.g., `pytest` against the local PostgreSQL 16 service in `docker-compose.yml`) to prove security fixes did not break expected behavior.
4. **Gate #8 Negative Regression Test Passing (When Applicable)**:
   - Required whenever any touched file affects **`RLS`**, **`EgressPolicy` (`D1`)**, the **Approval / Publication Gate (`D4`)**, or **`BYOK` (`P1.5`)**.
   - Must execute against a **real PostgreSQL 16 instance connected via the non-owner `app_runtime` role** (`RUNTIME_DATABASE_URL`, `rolbypassrls = false`), asserting that the unauthorized read/write/probe/egress/publish attempt fails as designed.

---

## Required Output Template

Also available standalone at [`../purpagent-security-harness/templates/guided-repair-closing-gate.md`](../purpagent-security-harness/templates/guided-repair-closing-gate.md).

```markdown
### PurpAgent Step 4 — Review-Guided Repair & Closing Gate
- **Repair Iteration:** `<1 of 2 | 2 of 2>`
- **Context Hygiene Check:** `PASS` (only compact 3-field report ingested; zero reviewer logs imported)

#### Obligation Tracking Table
| # | Files | Boundary | Obligation | Status (`SATISFIED` \| `REPAIRED` \| `BLOCKED`) | Evidence / Fix (`file:line` & test) |
| :- | :---- | :------- | :--------- | :---------------------------------------------- | :---------------------------------- |
| 1 | `<path:Lx-Ly>` | `<boundary>` | `<obligation>` | `<SATISFIED \| REPAIRED \| BLOCKED>` | `<exact fix summary or proof + file:line + test>` |

#### Closing Gate Checklist
- [ ] **Zero Blocked Obligations:** `BLOCKED = 0` (`SATISFIED = <n>`, `REPAIRED = <m>`)
- [ ] **Functional Tests Passed:** `<exact command run, e.g., pytest -q>` -> `<PASS / FAIL>`
- [ ] **Gate #8 Negative Security Regression Test (`app_runtime` on real PostgreSQL 16):** `<PASS (cite test function) | N/A (diff does not touch RLS, EgressPolicy, Approval Gate, or BYOK)>`
- [ ] **Anti-Loop Cap Respected:** `Iteration <= 2` (if still `BLOCKED` at iteration 2, halt and escalate)
- **Closing Gate Verdict:** `<READY TO ACCEPT | HALTED — BLOCKED ESCALATION>`
```
