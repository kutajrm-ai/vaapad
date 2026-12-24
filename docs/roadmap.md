# Roadmap and current scope

## Implemented in 0.1

- Portable assistant skill and protocol, 17 role commands and 110 starting controls.
- Apple-inspired, Material 3 and existing-brand design briefs.
- Dependency-free Python CLI, private project initialization and source lead scan.
- JSON/Markdown reports and a conservative reviewed-evidence gate.
- Regression tests and a ready-to-enable GitHub Actions test/build template.

## Next: verify on real applications

Select a representative web application and a mobile application. Run discovery,
PO and ALL first. Validate findings against actual behavior with synthetic data.
Use results to refine checks, eliminate false positives and measure whether fixes
improve task completion, accessibility, security and performance. Record the host
assistant/model/tool versions; do not assume identical results across assistants.

## Implemented in 0.2

- Opt-in OSV-Scanner dependency advisories, Gitleaks committed-history secrets
  and Semgrep code analysis, with shared redacted reports and failure-aware gates.
- Bounded tool processes and private snapshots that bypass target scanner config.
- Deterministic contract/failure tests and opt-in real-scanner synthetic tests.

## Implemented in 0.3 and 0.3.1

Version 0.3 expands the code catalog to 32 rules across 12 languages, adds paired
fixtures and automatic tests/scans. See `rule-coverage.md` and `ci.md` for actual
scope and the upstream scanner-tooling dependency blocker.

Version 0.3.1 resolves that blocker with a reviewed dependency-repaired Semgrep
wheel, full inventory scanning and compatibility/advisory regressions. See
`dependency-repair.md` for the maintenance and upstream replacement plan.

## Implemented in 0.4

- 16 distinct host-assistant contracts with executable session preparation.
- Bounded stack/route/test/schema/deployment and asset inventory; static HTML leads.
- Private role-specific working drafts, legal intake, remediation report imports,
  reviewed-evidence validation and ALL assessment-only child aggregation.
- Per-role preparation/completion and failure-path regression tests.

## Planned integrations; not implemented

1. Broader code rule/language coverage, SBOM support, more dependency formats and
   scanner compatibility matrices, preserving explicit partial-failure reporting.
2. Browser-based accessibility, visual, real-device and performance evidence,
   including authenticated critical journeys and assistive technology review.
3. Read-only database/cloud inventory adapters with least-privilege credentials,
   tenant-isolation fixtures, query-plan evidence and staged migration validation.
4. Reproducible report comparison, SARIF export, baselines and reviewed exceptions
   with expiry/owner. Preserve unknown status and avoid misleading launch scores.
5. Optional orchestration for specific AI providers with scoped tool permissions,
   enforceable cost/time budgets, prompt-injection defenses and an auditable ledger.
6. Optional dashboard and editor integrations after the core workflow is validated.

There is no automatic vulnerability patcher, arbitrary external command runner, autonomous
penetration-testing engine, model integration, production connector or SOC in
this release. Those require separate implementation, threat modeling and tests.
