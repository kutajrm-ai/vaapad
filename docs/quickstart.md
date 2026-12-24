# Start with one application

1. Open your existing application in an AI coding assistant with code access.
2. Paste the GitHub link and ask it to read `SKILL.md` and the protocol.
3. Run `VPAD ALL` for a broad assessment, or select a role below.
4. Read the findings and choose an implementation scope.
5. Run `VPAD VI` for confirmed security findings, or the relevant implementation
   mode for design/engineering work. Review its diff and test evidence.

## Copy/paste examples

```text
Use https://github.com/kutajrm-ai/vaapad. Read SKILL.md and the protocol.
VPAD PO: inspect this app and produce a PRD, feature inventory, user journeys,
prioritized backlog, acceptance criteria, architecture map and setup/user docs.
Label assumptions and cite evidence from the app. Save the docs locally.
```

```text
VPAD UI UX — Apple-inspired minimalism. Inspect our design system and critical
journeys. Redesign and implement responsive accessible screens on a local branch.
Preserve working features. Test loading/error/empty states, keyboard navigation,
contrast, reduced motion and phone layouts. Show the diff and test results.
```

```text
VPAD UI UX — Google Material 3. Keep our brand, establish reusable tokens and
consistent components, then implement and verify the priority user journeys.
```

```text
VPAD V: assess frontend, backend, mobile, API, database policies, storage and
deployment configuration available in this repository. Use synthetic data only.
No live attacks or production changes. Give evidence, severity, safe reproduction,
counterevidence, recommended fixes and tests. Mark unsupported checks not_checked.
```

```text
VPAD VI: revalidate the confirmed findings in .vpad/reports/assessment.json.
Implement relevant reversible local fixes, add regression tests and verify them.
Prepare migration/rollback plans for database changes. Do not change production.
Report fixed, unresolved and not_checked items with evidence.
```

```text
VPAD DB: inspect schemas, effective grants, row-level policies, storage permissions,
query plans, N+1 access, pagination, indexes and connection pooling. Prepare tested
staging migrations and rollback steps. Do not read customer records or alter the
production database.
```

```text
VPAD DEVOPS: review deployment configuration, secrets, TLS, edge rules, observability,
resource limits, backups and enforceable cost limits. Measure before proposing
Redis, queues or scaling. Implement local configuration fixes and document runtime
checks that still require access.
```

```text
VPAD LEGAL: inspect actual cookies, SDKs, forms, payments and data handling. Ask
for our legal entity, operating/customer countries and missing business facts.
Prepare privacy, terms, cookie and refund drafts marked for review. Separate
optional email/SMS marketing consent from core service use. Check current primary
sources and flag questions for qualified counsel. Do not publish the drafts.
```

## CLI is optional

The AI workflows work from the repository files alone. For local preparation,
run `vpad init /path/to/app` and then ask your assistant to read the generated
`.vpad/INSTRUCTIONS.md`. The command does not install a global slash command or
overwrite `CLAUDE.md`, `AGENTS.md`, Cursor rules or application source files.

For a standalone lead report:

```bash
vpad scan /path/to/app --domain security --domain database --format json --output new-report.json
vpad gate new-report.json
```

For deeper checks with separately installed tools:

```bash
vpad audit /path/to/app --allow-network --format json --output deep-report.json
vpad gate deep-report.json
```

See [scanner setup and privacy](scanners.md). Select local-only adapters using
`--scanner code --scanner secrets`. The offline `scan` command remains available.

Exit `0` means no leads at the chosen severity for completed scans; `1` means leads or
source budget coverage limits; `2` means invalid input/file error or an incomplete
requested integration. For `gate`, `0`
means the supplied report satisfies the chosen policy, `1` blocks, `2` is invalid.
Unknown controls still block the default gate after a clean scan.

## Evidence-backed role sessions

Use `vpad run PO --project /path/to/app` or another role instead of only printing
its brief. Open the generated HANDOFF.md in the coding assistant and ask it to
finish the role's work, required artifacts and evidence.json, then execute
`vpad verify-run RUN_FOLDER`. For LEGAL provide completed business intake through
`--context`; never guess jurisdictions. See [the completion guide](agents.md).
`run` returns 0 for successful preparation, not completion. `verify-run` returns
0 for consistent complete supplied evidence, 1 for incomplete work and 2 for invalid
input. This is separate from the more conservative all-control release gate.
