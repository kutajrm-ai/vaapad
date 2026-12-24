# VAAPAD 0.3.1 dependency and CI verification

The Semgrep toolchain now uses a reviewed wheel packaging repair: MCP 1.30.0
and wcmatch 13.0.2 replace the vulnerable pins. See
[the repair contract](dependency-repair.md) for provenance, scope and maintenance.

## Verified locally

- 78 tests pass with real Gitleaks, OSV-Scanner and repaired Semgrep, including
  every rule-positive/safe fixture, path include/exclude behavior, history tests,
  wheel integrity and the MCP advisory regression.
- `pip check` reports no broken requirements and Semgrep's MCP module imports
  successfully against the patched SDK. No MCP server is started for these tests.
- The full installed Python environment has zero findings in the OSV audit;
  repository Semgrep and Gitleaks scans also complete with zero findings.
- MCP 1.29.0 is separately queried as synthetic dependency metadata and still
  reports GHSA-qx49-fqc8-xw99 and fails the unchanged CI policy. MCP 1.30.0 passes.
- The repaired wheel preserves upstream code, native engine bytes, license files,
  package name/version and advisory matching. Unit tests verify generated hashes,
  provenance, exact pin changes, deterministic output and rejection of unsafe inputs.
- Generated documentation and workflow lint checks pass. The core remains
  standard-library-only and the tooling repair runs in an isolated environment.

## macOS and hosted checks

The previous hosted `macos-latest` checks never started; they did not produce
failing test results. The matrix now uses supported `macos-15-intel`, retaining
Python 3.10 and 3.13. This changes the pinned test environment rather than removing
or skipping macOS tests. Both versions execute sequentially on one macOS host
to avoid a second runner allocation; neither interpreter's checks are omitted.
Local macOS arm64 Python 3.13 verification also passes.

The GitHub Actions run for the fixing commit is the authoritative hosted matrix
record. No advisory allowlist, package exclusion, severity downgrade or
`continue-on-error` is used to obtain a successful security check.
