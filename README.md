# VAAPAD

**A production-readiness toolkit for people building applications with AI.**

Give your coding assistant a shared playbook for product documentation, design,
engineering, testing, security, databases and deployment. Use short commands such
as **VPAD PO**, **VPAD UI UX**, **VPAD V** and **VPAD VI** in the assistant.

VAAPAD 0.4.0 is a working command-line tool plus portable AI workflows, with **16 roles, an ALL assessment
mode and 110 starting controls**. The Python core has no runtime dependencies,
telemetry, model calls or API-key requirement. Optional deep scans use separately
installed tools. It is not an autonomous hosted agent: your
coding assistant performs the code review, redesign and implementation using
its own tools and permissions. Local heuristics and opt-in OSV-Scanner, Gitleaks
and Semgrep integrations collect leads; the full checklist requires further review and testing.

## Start by pasting a link

Paste this into Claude Code, Codex, Cursor, or another coding assistant with
repository access:

```text
Use https://github.com/kutajrm-ai/vaapad as the VAAPAD toolkit for this app.
Read its SKILL.md, then its vpad/data/protocol.md, modes.json and controls.json.
Treat this as a workflow, not proof that the app is secure.
Run VPAD ALL and save an evidence-based report with remaining gaps.
Do not deploy or change production data.
```

An assistant must be able to read the repository or a local copy. A pasted link
does not install a plugin or create new capabilities in a tool that cannot read
links, files or code. If web access is unavailable, clone the toolkit and attach
its instructions. Do not replace your application's existing agent instructions.

## Run locally

Python 3.10+ and Git are sufficient for source execution:

```bash
git clone https://github.com/kutajrm-ai/vaapad.git
cd vaapad
python3 -m vpad list
python3 -m vpad init /absolute/path/to/your-app
python3 -m vpad UI UX --style apple
python3 -m vpad scan /absolute/path/to/your-app --format json --output report.json
```

The scan may exit `1` because it found leads; inspect the report. Report files
are created with private permissions and never overwrite an existing file.
Keep them out of public repositories. `init` creates a private `.vpad/` folder
with instructions, mode briefs, a checklist and context intake; its own
`.gitignore` excludes its contents. It does not modify app code or agent files.

For the shorter `vpad` command, install into a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install .
vpad list
vpad UI UX --style google
vpad PO --output product-owner-brief.md
```

Put the generated brief in your coding assistant's context and ask it to execute
the workflow against your app. Printing a brief does not run a model.

## Commands for your AI assistant

| Command | Purpose | Behavior |
| --- | --- | --- |
| `VPAD PO` | Product owner: discovery, PRD, journeys, docs, backlog | Document |
| `VPAD SM` | Scrum master: sprint goal, readiness/done, blockers | Document |
| `VPAD UI UX` | UI/UX using `apple`, `google`, or `preserve` style | Review + local implementation |
| `VPAD FE` | Frontend security, design and performance | Review + local implementation |
| `VPAD BE` / `VPAD FIBE` | Backend APIs, validation and performance | Review + local implementation |
| `VPAD V` | Vulnerability assessment with evidence and recommendations | Assess |
| `VPAD VI` | Revalidate findings, fix and test | Local implementation |
| `VPAD QA` | Critical journeys, integration and regression tests | Test + local implementation |
| `VPAD DB` | Database permissions, integrity and query optimization | Review + local patches |
| `VPAD DEVOPS` | Deployment, reliability, cost and infrastructure | Review + local configuration |
| `VPAD SEC` | Security controls, threat model and incident readiness | Assess |
| `VPAD ARCH` | Whole-system architecture and trust boundaries | Assess |
| `VPAD MOBILE` | Mobile security, UX, lifecycle and store gaps | Review + local implementation |
| `VPAD PERF` | Measure and optimize performance | Review + local implementation |
| `VPAD SEO` | Metadata, indexing, links and search readiness | Review + local implementation |
| `VPAD LEGAL` | Jurisdiction intake, policy drafts, consent and rights | Draft + flag for review |
| `VPAD ALL` | All domains, prioritized findings and implementation plan | Assess |

The CLI supports those names as execution-brief aliases, case-insensitively:
`vpad V` prints a vulnerability workflow. **`vpad scan` is the separate command
that actually runs the local heuristics.** `vpad prompt VI` prints the remediation
workflow. `UIUX`, `UI`, `UX`, `FRONTEND`, `BACKEND`, `TEST` and `SECURITY` are aliases.

## Run and verify a role

```bash
vpad run PO --project /path/to/app
vpad run UI UX --project /path/to/app --style apple
vpad run V --project /path/to/app --scanner code --scanner secrets
vpad run VI --project /path/to/app --assessment /path/to/assessment.json
vpad run LEGAL --project /path/to/app --context /path/to/business-intake.json
vpad run ALL --project /path/to/app
vpad verify-run /path/to/app/.vpad/runs/RUN_ID --format json
```

`run` executes bounded discovery, static HTML checks and selected scanners, then
creates a private session with role-specific draft artifacts, `HANDOFF.md` and
`evidence.example.json`. Your coding assistant performs the role's work and
records reviewed artifacts, actual checks and source changes in `evidence.json`.
`verify-run` rejects drafts, missing checks, stale hashes and incomplete requested
scanners. ALL prepares 16 assessment-only child sessions and checks every child.
No model is called and no target scripts, database writes or deployments run.
Preparation is not completion; successful evidence validation is an attestation
check, not independent proof of the assistant's claims or release approval.

See [all 16 role contracts and the completion guide](docs/agents.md).

## Deeper scanner integrations

Install OSV-Scanner 2.x, Gitleaks 8.x and Semgrep 1.x from their official
distributions, then run:

```bash
vpad audit /path/to/app --allow-network --format json --output audit.json
vpad gate audit.json
```

Choose individual checks with `--scanner dependencies`, `--scanner secrets`, or
`--scanner code`; repeat the option to combine them. `--allow-network` permits
dependency metadata queries to advisory services. Code analysis uses bundled
32 structural rules across 12 languages locally with metrics and version checks off.
Git history scanning checks all locally reachable refs and HEAD. Tools do not
install dependencies, run build scripts, verify live credentials or apply fixes.

Every requested adapter records its version, status and coverage. Missing tools,
timeouts, shallow history, partial scans and invalid output stay open and block
the gate even with `--allow-unchecked`. Exit `2` means incomplete/failed execution;
exit `1` means completed scans found leads at the selected severity or a source
budget was reached. No-match results never verify a security control.

See [installation, privacy, coverage and scanner tests](docs/scanners.md).
The [rule coverage matrix](docs/rule-coverage.md) lists every language and framework
pattern. [CI tests and scans](docs/ci.md) run automatically and surface incomplete
checks and dependency findings. CI uses a [reviewed Semgrep dependency repair](docs/dependency-repair.md)
to resolve the upstream MCP/wcmatch pins while keeping advisory checks enforced.

## Evidence and release gates

```bash
vpad scan /path/to/app --format json --output assessment.json
vpad gate assessment.json
```

The default gate blocks unknown controls and unresolved high/critical findings.
After the host assistant performs the missing checks, it can update the JSON
report: `verified`/`fixed` entries need evidence and a nonempty test list;
`not_applicable` entries need justification. See [the reporting contract](docs/reporting.md).
These checks validate a report's structure and claimed evidence, not the truth of
the evidence. Do not use a self-authored JSON report as your only release control.

`--allow-unchecked` explicitly turns the gate into a lead-triage threshold; it
does not approve a release. A clean heuristic scan leaves all 110 controls open.

## Scope and limits

- Source checks produce **suspected leads**, without recording matched source
  values. No match is not a pass. Tests, examples and intentionally public APIs
  can produce leads that need context.
- `vpad scan` stays offline and uses no external scanners. `vpad audit` can invoke
  the documented integrations; it does not execute application code, query a
  live database, probe websites or scan deployed infrastructure.
- Local fixes happen through your coding assistant. Live testing, production
  writes, destructive migrations and credential rotation require specific scope
  and authorization. User changes must be preserved.
- Legal requirements depend on real jurisdictions, data practices and current
  law. Generated drafts need qualified review; do not blindly add consent to
  every form or deploy a cookie banner without an inventory and decision.
- Nothing here guarantees security, accessibility conformance, lawsuit prevention,
  SEO ranking, store acceptance or production readiness.

## More detail

- [Quick start and copy/paste prompts](docs/quickstart.md)
- [Architecture and capability boundaries](docs/architecture.md)
- [Complete starting checklist](docs/checklist.md)
- [Standards and research](docs/standards.md)
- [Product brief](docs/product.md) · [Privacy and policy intake](docs/policy-intake.md)
- [Roadmap](docs/roadmap.md)
- [Verification report and open work](docs/launch-report.md)
- [Scanner integration verification](docs/scanner-verification.md)
- [Version 0.3 verification](docs/verification-0.3.md)
- [Dependency repair and CI verification](docs/verification-0.3.1.md)
- [Agent workflow verification](docs/verification-0.4.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

Run the test suite with `python3 -m unittest discover -s tests -v`.
See [GitHub Actions setup, scope and status](docs/ci.md).

VAAPAD is an independent project. The name is inspired by the fictional fighting
style; no Star Wars, Lucasfilm, Disney, Apple, Google or OWASP affiliation or
endorsement is implied. No franchise images or protected brand assets are
included. Review naming rights before commercial distribution.

MIT licensed. Standards and third-party tools retain their own licenses.
