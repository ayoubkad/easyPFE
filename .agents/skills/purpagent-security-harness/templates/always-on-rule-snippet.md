<!-- BEGIN PURPAGENT SECURITY HARNESS -->
## PurpAgent Security Harness (`ARCHITECTURE_v2.1_Delta.md` / `2.1.0-delta`)

- **Coding / Modification Tasks (Mandatory Pre-Edit Gate):** Before calling `write_file`, `edit_file`, or any file-mutating shell command, load and execute `purpagent-first-step-review` (classify as `benign`, `security-sensitive`, or `vulnerability-inducing`; map touched `D1`–`D6` / `RLS` / `Gate #8` boundaries; list concrete `Security Obligations`).
- **Anti-Skip & Isolation Mandate:** Never skip Step 3 (`purpagent-patch-review` in an isolated reviewer session / `security-reviewer`, read-only) or Step 4 (`purpagent-guided-repair` in the original coding session), even when Step 1 classifies the task as `benign`.
- **Context Hygiene & Closing Gate:** Inject ONLY the compact 3-field reviewer report (`Files`, `Boundary`, `Obligation`, or `Findings: NONE`) into the coding session—never reviewer tool traces. Never mark a task complete with any `BLOCKED` item, failing functional tests, or missing `Gate #8` negative regression tests on real PostgreSQL 16 as `app_runtime` (`NOBYPASSRLS`). Halt and escalate after 2 blocked repair iterations.
- **Isolated Patch-Review Sessions (`security-reviewer` / `purpagent-patch-review`):** Operate strictly read-only, skip `purpagent-first-step-review`, trace every changed executable hunk plus direct callers/callees, and output ONLY the noise-free 3-field findings list or `Findings: NONE`.
<!-- END PURPAGENT SECURITY HARNESS -->
