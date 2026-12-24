# Version 0.4 agent workflow verification

The audit found that the 16 roles previously had instruction briefs, while the
executable runtime primarily covered scanning. Version 0.4 adds distinct role
contracts, bounded session preparation and completion-evidence validation for
all 16. It retains the recommended host-assistant architecture: reasoning, code
changes and runtime tests are performed by the assistant in the user's app.

## Implemented

- `vpad run MODE`: source/asset inventory, static HTML leads, optional scanners,
  role-specific private working drafts, context intake and a host handoff.
- `vpad verify-run`: required reviewed artifacts, exact role checks, evidence
  hashes, current source fingerprints and before/after change records.
- VI same-project assessment imports discard arbitrary finding text, require
  revalidation and a verified disposition for every finding.
- LEGAL blocks missing business/jurisdiction context; rights and policy drafts
  do not invent ownership, legal facts or enforceability.
- ALL creates 16 assessment-only child sessions and requires every child to
  satisfy its evidence contract. It does not authorize application changes.
- Existing brief aliases, source scans and the conservative release gate remain
  available. No runtime dependencies, provider keys or target script execution
  were added.

## Executed local verification

| Check | Result |
| --- | --- |
| Offline suite | 138 tests, 130 passed, 8 opt-in live tests skipped |
| Full suite with real scanners/network fixtures | 138 passed, 0 skipped |
| Each role | Separate preparation and completion-contract tests for all 16 |
| Shared failure tests | Drafts, stale references, altered source, incomplete scans, missing intake, unsafe paths, malformed HTML, file budgets and ALL child failures rejected |
| Coverage of new runtime modules | Python standard-library trace line coverage: agents 98%, completion 83%, project 95%, storage 100%, webchecks 97% |
| Generated checklist/rule documentation | Both consistency checks passed |
| Wheel | Built/installed 0.4.0; role JSON and new modules present; no tests/private runs packaged |
| Installed CLI outside checkout | All 16 preparations and ALL aggregation executed; unreviewed drafts remained incomplete |
| Semgrep 1.190.0 | Completed, 0 findings with bundled rules |
| Gitleaks 8.30.1 | Committed history and Git-visible working source completed, 0 findings |
| OSV-Scanner 2.8.1 | Installed Python/tooling inventory completed, 0 advisories |
| Diff | Whitespace check passed; scope reviewed |

Coverage was measured with `python -m trace --count --missing --summary` while
running the full live suite. It is line coverage, not branch coverage or proof of
correctness. Synthetic host attestations test the completion validator; they do
not represent an LLM completing a real design, database migration or legal review.
A broad directory secret scan also found an existing synthetic token fixture in
generated Python bytecode; the Git-visible source scan excluded generated files
and found no secrets. No advisory or source finding was suppressed.

The existing [GitHub Actions workflow](../.github/workflows/ci.yml) automatically
runs these role tests on Linux, Windows and macOS, with Python 3.10 and 3.13, and
runs the real scanners in its Linux security job. Consult the
[Actions results](https://github.com/kutajrm-ai/vaapad/actions) for hosted outcomes;
local results alone do not establish hosted acceptance.

The first hosted Windows run exposed a root-relative imported-path validation
gap. The validator now uses platform-independent POSIX report paths, rejecting
absolute, parent-traversal, drive and backslash paths consistently. HTML checks
also normalize valueless attributes and treat invalid form methods as GET.

## Still open

- Browser, real-device, read-only database and cloud inventory adapters are not
  built into the CLI. The host needs appropriate tools, access and actual checks.
- No standalone AI provider runtime, unattended orchestration, dashboard or
  autonomous production fixer is implemented. This was the recommended initial
  architecture for the user's GitHub-link/VPAD-command workflow.
- End-to-end evaluation on representative real web/mobile applications and across
  host assistants remains necessary. Contract tests cannot assess model judgment.
- Unsupported formats, excluded directories and live environments are outside
  bounded discovery. Evidence validation cannot establish the truth of an
  attestation or prevent a malicious actor rewriting the entire private session.
- No security certification, accessibility conformance, legal assurance or launch
  approval follows from a completed role or successful CI run.

See [the role contracts and completion guide](agents.md) for practical usage.
