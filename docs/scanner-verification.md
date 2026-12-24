# VAAPAD 0.2 scanner verification

This is the historical 0.2 report. See [version 0.3 verification](verification-0.3.md)
for expanded language/framework checks and automatic CI.

## Delivered

- `vpad audit` with explicit `dependencies`, `secrets` and `code` adapters.
- OSV-Scanner dependency advisories, severity, affected package versions, advisory
  links and fixed-version events. No package installs or automatic upgrades.
- Gitleaks committed-history detection across local refs and HEAD, including
  deleted credentials retained in historical commits or local tags.
- Semgrep structural code analysis using eight original rules for Python, JS and
  TS; these do not provide comprehensive language/framework coverage.
- Private bounded snapshots, fixed subprocess arguments, sanitized environments,
  process/output deadlines, redacted field normalization, stable grouped findings
  and incomplete-run blocking in both full and triage evidence gates.
- Version bumped to 0.2.0. The offline `scan` interface and legacy reports remain
  supported. The Python core still has no runtime dependencies.

## Verification scope and evidence

Local verification used macOS on Apple Silicon and Python 3.13, with
OSV-Scanner **2.8.1**, Gitleaks **8.30.1** and Semgrep **1.190.0**.

```bash
VPAD_LIVE_SCANNERS=1 VPAD_LIVE_NETWORK=1 python3 -m unittest discover -s tests -v
python3 scripts/render_checklist.py --check
git diff --check
python3 -m pip wheel . --no-deps --wheel-dir dist
```

**61 tests pass**, including five real-scanner integration tests:

1. An uninstalled npm lockfile containing lodash 4.17.20 yielded known OSV
   advisories, including GHSA-35jh-r3h4-6jhm. No node_modules were created.
2. A temporary Git repository contained a synthetic credential reachable only
   from a tag after its file was removed from the current branch. Gitleaks found
   it, and the credential did not appear in the normalized report. Target ignore
   configuration did not suppress it.
3. A nested Git path was rejected to avoid scanning a parent repository; a
   synthetic shallow clone was correctly marked partial.
4. Semgrep detected all eight bundled rules in synthetic files under `tests/`,
   despite target ignore files. No raw source snippets entered the report.
5. A safe source file produced no Semgrep findings and did not mark controls verified.

Deterministic tests cover process-tree cancellation, stdout limits, stderr and
secret-field suppression, environment isolation, missing tools, tool errors,
invalid output, explicit network permission, file/symlink/snapshot limits,
coverage gaps, severity fallback, fixed-version metadata, grouped IDs, Markdown
escaping, gate rejection and existing toolkit behavior.

The built wheel was installed in a fresh virtual environment. From outside the
checkout, its CLI and packaged rule assets were exercised with a real scanner
and a gate check. This checks installation without relying on imports from the
source directory.

A local audit of VAAPAD itself completed Semgrep and Gitleaks execution with no
findings from those adapters. The lightweight heuristics still produce expected
leads in detector patterns, test fixtures and report metadata construction; they
remain review leads. The toolkit has no declared Python runtime dependencies or
supported dependency lockfile, so no dependency audit of VAAPAD itself is claimed.

## Remaining limits

- Linux, Windows, other Python versions and other scanner releases have not been
  executed locally. The CI template covers the general OS/Python matrix and a
  macOS live-scanner job, but is inactive because the publishing credential lacks
  GitHub workflow scope. No hosted results are claimed.
- Broader rule/language coverage, additional lockfile/SBOM formats and validation
  against representative real applications remain follow-up work.
- No live application, database, infrastructure, credential validity or exploit
  testing was performed. Passing tests or clean tool runs do not establish that
  an application is safe or compliant.
- External tools are trusted software, not sandboxed processes. Dependency
  metadata leaves the machine only in explicitly enabled dependency scans.

See [the scanner guide](scanners.md) for setup, exact scope, privacy and statuses.
