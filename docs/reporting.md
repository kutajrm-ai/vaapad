# Evidence contract

The JSON scanner report has `schema_version: 1`, a project path, commit (or null),
UTC creation time, scope/coverage, limitations, findings and every current control.
It contains paths and line numbers but never matching source excerpts. Paths and
architecture information can still be sensitive. Store reports privately and
exclude them from version control. The CLI uses mode 0600 on Unix for created files.

## Statuses

| Status | Meaning | Required evidence |
| --- | --- | --- |
| `not_checked` | No adequate verification | Missing access/test and next step |
| `suspected` | A heuristic or hypothesis needs validation | Location and review task |
| `confirmed` | Reproduced in scope with impact | Redacted reproduction and impact |
| `fixed` | Patch and behavior verified | Evidence and nonempty passing test records |
| `verified` | Control behavior tested | Evidence and nonempty passing test records |
| `not_applicable` | Does not apply to this actual app | A specific justification |

Example of a reviewed control (the complete report still needs all controls):

```json
{
  "id": "SECURITY-02",
  "title": "Tenant and record authorization",
  "domain": "security",
  "status": "verified",
  "evidence": "tests/authorization.test.ts:42; two synthetic tenants, API and policy tests",
  "justification": "",
  "in_scope": true,
  "tests": [{
    "command": "npm test -- authorization",
    "expected": "User A cannot read, change, delete or export user B records",
    "actual": "Synthetic cross-tenant requests rejected; all covered assertions passed",
    "result": "pass"
  }]
}
```

Preserve stable finding IDs. Add reviewer, owner, impact, reproduction,
counterevidence and risk acceptance as appropriate; the CLI tolerates additional
fields. Never put session values, database rows or production credentials into
evidence. A reviewed JSON file is a human/assistant assertion, not a signed proof.

## Gate semantics

`vpad gate` validates the report, rejects truncated coverage, rejects unresolved
findings at or above `--fail-on` (default `high`) and blocks every control that
is not `verified`, `fixed` or justified `not_applicable`. All controls must appear
exactly once. Narrowing scan domains does not remove unknown controls from the
release gate. The gate cannot independently verify runtime evidence.

Integrated audits add `scope.requested_scanners` and matching `scanner_runs`.
Each execution identifies its tool/version, status, coverage, lead count,
network requirement and duration. No raw stdout, stderr, source snippets, author
details or secret matches are included. Advisory metadata such as package name
and version can still be sensitive. Integrated audits use schema version 2 so
older gates reject them instead of silently ignoring execution failures. VAAPAD
0.2 accepts both legacy local-scan schema 1 and integrated schema 2. Do not
downgrade an integrated report to schema 1.

The gate rejects missing/duplicate execution records and any requested scanner
that did not complete. Shallow history, truncated snapshot/output, parse errors,
missing tools and a lack of supported inputs cannot be hidden as clean results.

`--allow-unchecked` disables the complete-control requirement for triage and
retains the severity threshold, truncation and integration execution checks. It must not be presented
as release approval. Even a satisfied complete-control gate cannot guarantee
safety, certification or legal compliance.
