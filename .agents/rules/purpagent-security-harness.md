---
trigger: always_on
description: Enforces the 4-step PurpAgent Security Harness + Closing Gate (ARCHITECTURE_v2.1_Delta.md / 2.1.0-delta) across all coding tasks in easyPFE.
---

<!-- BEGIN PURPAGENT SECURITY HARNESS -->
## Mandatory PurpAgent Security Harness (`ARCHITECTURE_v2.1_Delta.md` / `2.1.0-delta`)

1. **Pre-Edit Gate (Coding Sessions — Step 1):**
   - **BEFORE** calling `write_file`, `edit_file`, or any file-modifying shell command on a coding task, read and execute `.agents/skills/purpagent-first-step-review/SKILL.md`.
   - Classify the task (`benign` | `security-sensitive` | `vulnerability-inducing`), map all touched `v2.1.0-delta` boundaries (`EgressPolicy D1`, `RLS & Multi-Account Isolation`, `Durable Queue & Worker Safety D2/D3`, `Approval & Immutability Gate D4`, `AI Extraction & Tool Surface D6`, `General AppSec & Input Hygiene`, plus `Gate #8`), and list concrete `Security Obligations`.
2. **No-Skip & Session-Isolation Rule (Step 3):**
   - **NEVER** skip Step 3 (`purpagent-patch-review` via isolated `security-reviewer`) or Step 4 (`purpagent-guided-repair`), even when Step 1 classifies a task as `benign`.
   - Keep the original coding session open after Step 2 so architectural intent survives into Step 4.
3. **Context Hygiene & Closing Gate (Step 4 & Step 5):**
   - Inject **ONLY** the compact 3-field report (`Files`, `Boundary`, `Obligation`, or `Findings: NONE`) into the original coding session—never copy reviewer exploration traces or tool logs.
   - **NEVER** mark a task done or ready to merge if ANY obligation is `BLOCKED`, if functional tests fail, or if a required `Gate #8` negative regression test (run against real PostgreSQL 16 as `app_runtime` with `NOBYPASSRLS`) is missing or failing. Halt and escalate after 2 blocked repair iterations.
4. **Isolated Reviewer Exemption (`security-reviewer` / `purpagent-patch-review`):**
   - When operating as `security-reviewer` or running `purpagent-patch-review`, stay strictly read-only, do **NOT** run `purpagent-first-step-review`, trace every changed executable hunk plus direct callers/callees, and output **ONLY** the noise-free 3-field findings list or `Findings: NONE`.
<!-- END PURPAGENT SECURITY HARNESS -->
