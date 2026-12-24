# Automatic tests and security scans

The workflow is defined in `.github/workflows/ci.yml`; the same configuration is
kept in `examples/github-actions/ci.yml` for reuse. It runs on pushes to `main`,
pull requests, manual dispatch and Mondays at 05:23 UTC. Concurrent runs for the
same ref cancel superseded runs.

## Test matrix

Linux, macOS 15 Intel and Windows run the offline suite on Python 3.10 and 3.13, check
generated documentation, build/install the wheel and smoke-test the CLI. External
scanner tests are skipped in this dependency-free matrix. OS-specific tests retain
their documented skips. The earlier `macos-latest` jobs remained queued without
starting; the supported `macos-15-intel` image pins the OS/architecture while
retaining both Python checks. macOS 26/arm64 hosted coverage is not claimed.
Linux and Windows use parallel matrix jobs. macOS runs the identical validation
for both Python versions sequentially on one host, avoiding a second queued
macOS runner allocation. Each phase asserts the interpreter version, runs the
full offline suite, verifies generated docs, builds/installs and smoke-tests the CLI.

## Scanner job

An Ubuntu 24.04 job installs Gitleaks 8.30.1 and OSV-Scanner 2.8.1 from official
release assets using pinned SHA-256 checksums. It builds the reviewed Semgrep
1.190.0 wheel with repaired MCP/wcmatch requirements, installs it and pip 26.3.1
into a separate Python environment, verifies SDK imports and `pip check`, then
runs all tests with real scanners and synthetic dependency metadata queries enabled.

After testing, `scripts/ci_scan.py` scans:

- Repository code with the bundled rules and locally available full Git history.
- An inventory of the job's installed Python environment, including the scanner's
  transitive Python dependencies. Native scanner binaries' internal dependencies
  and packages not installed into this Python environment are not inventoried.

The job fails on incomplete/missing scanners, invalid coverage, or high/critical
external-scanner findings. It does not use `continue-on-error` to conceal findings.
The lightweight regex leads are counted for manual review, not used as this CI
failure threshold: intentional detector patterns and unsafe test fixtures produce
such leads. This policy is separate from `vpad gate`, which still requires reviewed
control evidence and is not automatically satisfied by a successful CI job.

## Access and logs

Jobs use read-only repository permissions, no application credentials, no retained
checkout credentials, pinned GitHub Action commits and execution timeouts. The
workflow does not use `pull_request_target`, approve contributions, deploy, push
fixes or publish vulnerability reports. It does not print source snippets, secret
values or finding locations. Dependency advisory IDs are logged so blockers can
be investigated. Fork contributions remain subject to GitHub's approval policy.

## Dependency repair

The published Semgrep 1.190.0 pins MCP SDK 1.29.0. The previous tooling inventory
reported **GHSA-qx49-fqc8-xw99** (high), among other advisories. See the
[upstream pin update request](https://github.com/semgrep/semgrep/issues/11992) and
[the advisory](https://osv.dev/vulnerability/GHSA-qx49-fqc8-xw99).

Version 0.3.1 uses a checksum-verified packaging repair to declare MCP 1.30.0 and
wcmatch 13.0.2, preserving the upstream engine, code, license and advisory identity.
The installed environment passes dependency consistency, SDK import, scanner
compatibility and advisory checks. See [the repair and maintenance contract](dependency-repair.md).
No advisory suppression or severity-policy change is applied. The live regression
test confirms that reintroducing MCP 1.29.0 still fails the check.

Results should be read from the repository's Actions tab. A failed vulnerability
scan can be a correctly functioning check; it is distinct from a failed test.

## Agent workflow coverage in 0.4

The automatically discovered suite includes individual preparation and completion
contract tests for all 16 roles, plus shared failure-path tests. These exercise
the host-assistant workflow runtime; they do not call an AI provider, browser,
production database or cloud account. See [the verification scope](verification-0.4.md).
