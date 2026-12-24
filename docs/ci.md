# Automatic tests and security scans

The workflow is defined in `.github/workflows/ci.yml`; the same configuration is
kept in `examples/github-actions/ci.yml` for reuse. It runs on pushes to `main`,
pull requests, manual dispatch and Mondays at 05:23 UTC. Concurrent runs for the
same ref cancel superseded runs.

## Test matrix

Linux, macOS and Windows run the offline suite on Python 3.10 and 3.13, check
generated documentation, build/install the wheel and smoke-test the CLI. External
scanner tests are skipped in this dependency-free matrix. OS-specific tests retain
their documented skips.

## Scanner job

An Ubuntu 24.04 job installs Gitleaks 8.30.1 and OSV-Scanner 2.8.1 from official
release assets using pinned SHA-256 checksums. It installs Semgrep 1.190.0 and pip
26.3.1 into a separate Python environment, then runs all tests with real scanners
and synthetic dependency metadata queries enabled.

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

## Current upstream blocker

The latest published Semgrep 1.190.0 pins MCP SDK 1.29.0. The installed-tooling
dependency scan reports **GHSA-qx49-fqc8-xw99** (high), among other advisories;
reported fixed MCP versions include 1.30.0 and 2.2.0. See the
[upstream pin update request](https://github.com/semgrep/semgrep/issues/11992) and
[the advisory](https://osv.dev/vulnerability/GHSA-qx49-fqc8-xw99).

VPAD only invokes local Semgrep scans and does not run its MCP server or OAuth
client. That scope difference is useful context, not an automatic risk waiver.
The workflow deliberately reports the dependency finding and fails its security
job until a compatible patched tool release is selected or an explicitly reviewed
policy is introduced. Do not force-install incompatible dependencies or hide the
finding merely to make a check green. Pip was updated to remove advisories in the
previous tooling environment. Medium advisories also remain visible.

Results should be read from the repository's Actions tab. A failed vulnerability
scan can be a correctly functioning check; it is distinct from a failed test.
