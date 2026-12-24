# Reviewed Semgrep dependency repair

VAAPAD 0.3.1 uses the published Semgrep 1.190.0 engine and CLI with a reviewed
wheel packaging repair. The official release still declares `mcp==1.29.0` and
`wcmatch~=8.3`. The repaired wheel declares **MCP 1.30.0** and **wcmatch 13.0.2**,
which resolve the advisories found in the previous installed tooling inventory.

## What changes

`scripts/build_semgrep_wheel.py` downloads an exact, checksum-pinned upstream
wheel for Linux x86-64 or macOS arm64. It validates the expected distribution and
dependency pins, repairs the two `Requires-Dist` entries, adds wheel build tag
`1vpad1` and an installed provenance record, and regenerates every wheel RECORD
hash. Upstream source files, native engine bytes and license files are preserved.

The distribution name and version remain `semgrep==1.190.0`, so OSV continues
matching advisories against the upstream identity. MCP and wcmatch are genuinely
upgraded and remain in the installed-package inventory. No ignored advisory,
package exclusion, severity change, incompatible forced install or risk waiver is
used. `pip check` validates the repaired dependency declarations against the
installed versions. This is a VAAPAD-maintained packaging derivative, not an
official patched Semgrep release or an upstream compatibility guarantee.

## Install the reviewed toolchain

On a reviewed platform, create an isolated tools environment outside the target
application. Do not replace an existing user environment blindly:

```bash
python3 scripts/build_semgrep_wheel.py /absolute/path/to/new-wheels
python3 -m venv /absolute/path/to/new-tools
/absolute/path/to/new-tools/bin/python -m pip install --upgrade pip==26.3.1
/absolute/path/to/new-tools/bin/python -m pip install /absolute/path/to/new-wheels/*.whl
/absolute/path/to/new-tools/bin/python scripts/verify_semgrep_toolchain.py
```

Activate that environment or put its `bin` on PATH to use the repaired Semgrep.
Install Gitleaks/OSV separately as documented in the scanner guide. The helper
verifies installed versions and repair provenance, imports Semgrep's MCP module
without starting a server, and runs `pip check`. Unsupported wheel platforms need
a separately reviewed source hash and compatibility run; no automatic fallback
to an unreviewed wheel is provided. The Python VAAPAD core remains independent
of these optional tools.

## Verification and enforcement

All rule-positive and safe fixtures and an additional Semgrep include/exclude
path test run against the repaired environment. Live tests query MCP 1.29.0 and
1.30.0 separately: the former still produces GHSA-qx49-fqc8-xw99 and fails the CI
policy; the patched version does not. The complete installed Python inventory
is scanned normally. The CI severity threshold and missing-scanner failures are
unchanged. A future matching high/critical advisory still fails CI.

Wheel unit tests verify unchanged code/licenses, identity preservation, expected
dependency pins, regenerated hashes, deterministic output, checksum/size rejection,
unsafe-entry rejection and refusal to overwrite existing output files.

Review this repair whenever upgrading Semgrep. Once an official compatible release
declares fixed dependencies, remove the local build step after the same regression
and dependency checks pass. Original release metadata must not silently drift.
