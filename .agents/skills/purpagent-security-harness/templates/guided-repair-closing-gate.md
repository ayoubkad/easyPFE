### PurpAgent Step 4 — Review-Guided Repair & Closing Gate
- **Repair Iteration:** `<1 of 2 | 2 of 2>`
- **Context Hygiene Check:** `PASS` (only compact 3-field report ingested; zero reviewer logs imported)

#### Obligation Tracking Table
| # | Files | Boundary | Obligation | Status (`SATISFIED` \| `REPAIRED` \| `BLOCKED`) | Evidence / Fix (`file:line` & test) |
| :- | :---- | :------- | :--------- | :---------------------------------------------- | :---------------------------------- |
| 1 | `<path:Lx-Ly>` | `<boundary>` | `<obligation>` | `<SATISFIED \| REPAIRED \| BLOCKED>` | `<exact fix summary or proof + file:line + test>` |

#### Closing Gate Checklist
- [ ] **Zero Blocked Obligations:** `BLOCKED = 0` (`SATISFIED = <n>`, `REPAIRED = <m>`)
- [ ] **Functional Tests Passed:** `<exact test command, e.g., pytest -q>` -> `<PASS / FAIL>`
- [ ] **Gate #8 Negative Security Regression Test (`app_runtime` on real PostgreSQL 16):** `<PASS (cite test function) | N/A>`
- [ ] **Anti-Loop Cap Respected:** `Iteration <= 2` (halt and escalate to developer if still `BLOCKED` after iteration 2)
- **Closing Gate Verdict:** `<READY TO ACCEPT | HALTED — BLOCKED ESCALATION>`
