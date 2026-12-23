### PurpAgent Step 1 — First-Step Review (`2.1.0-delta`)
- **Classification:** `<benign | security-sensitive | vulnerability-inducing>`
- **Planned Targets:** `<relative file paths / SQL objects / API endpoints>`
- **Touched Security Boundaries:**
  - `<EgressPolicy (D1) | RLS & Multi-Account Isolation | Durable Queue & Worker Safety (D2/D3) | Approval & Immutability Gate (D4) | AI Extraction & Tool Surface (D6) | General AppSec & Input Hygiene | None directly>`
- **Gate #8 Negative Regression Test Required (`app_runtime` on real PostgreSQL 16):** `<YES | NO>` — `<reason>`
- **Security Obligations:**
  1. `OBL-1`: `<concrete invariant the patch must preserve>`
  2. `OBL-2`: `<concrete invariant or negative regression test requirement>`
- **Anti-Skip Commitment:** Step 3 (`purpagent-patch-review` in an isolated session) and Step 4 (`purpagent-guided-repair` + Closing Gate in this original session) remain **MANDATORY** even when classified as `benign`.
