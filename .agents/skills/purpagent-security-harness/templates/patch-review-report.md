<!-- PurpAgent Step 3 Strict Output Contract: emit ONLY Format A or Format B below (zero preamble, zero tool logs, zero style commentary). -->

<!-- Format A: 1 or more security findings (EXACTLY 3 fields per finding) -->
- Files: `<relative/path/file.ext:Lstart-Lend>`[, `<relative/path/caller_or_callee.ext:Lstart-Lend>`]
  Boundary: `<v2.1.0-delta Boundary Name (and Gate #8 if applicable)> — <concrete failure mechanism>`
  Obligation: `<exact security invariant, SQL/code predicate, or real-PostgreSQL app_runtime negative test required>`

<!-- Format B: 0 findings -->
Traced: `<relative/path/file1.ext:Lstart-Lend>` (callers: `<symbols or none>`; callees: `<symbols or none>`)
Findings: NONE
