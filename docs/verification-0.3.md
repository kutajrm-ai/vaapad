# VAAPAD 0.3 verification

This records the initial 0.3 work. Version 0.3.1 resolves its scanner dependency
blocker using the [reviewed dependency repair](dependency-repair.md); the original
findings below remain historical evidence.

## Implemented

- 32 bundled rules with positive and safe fixtures across Python, JavaScript,
  TypeScript, Go, Java, C#, PHP, Ruby, Kotlin, Swift, Rust and Dart.
- Framework/API patterns for Django, Flask, FastAPI/Starlette, Express, React,
  Angular, JDBC, Spring Security, ASP.NET Core, Laravel, Rails, Android WebView,
  WebKit, Diesel and Flutter WebView.
- A single language-extension catalog drives code snapshots; reports identify
  the rules/languages selected and attach framework metadata where applicable.
- Automatic test and scanner workflow, checksum-pinned native-tool installer,
  explicit CI finding policy and installed Python dependency inventory.

## Local verification

**72 tests passed**, including six real-scanner tests. All 32 positive fixtures
were detected at their expected paths; all 32 safe fixtures produced no Semgrep
findings. Tests also cover new input extensions, fixture/control consistency,
checksum/format rejection, safe archive handling, no-overwrite installation,
missing/failed CI scanners, high-severity failures and log redaction.
The first hosted run also exposed a legacy Windows output-encoding problem;
the CLI now configures UTF-8 redirected output and has a regression test for it.

The verified local toolchain is Python 3.13 on macOS Apple Silicon with Semgrep
1.190.0, Gitleaks 8.30.1, OSV-Scanner 2.8.1 and actionlint 1.7.12. Both Linux
native scanner release checksums were verified against the pinned downloads.
The workflow passes actionlint. Wheel build and installed-package checks are
performed in addition to the source tests.

## Findings and limits

The actual installed-tooling dependency audit detects a high-severity advisory
in Semgrep's pinned MCP dependency and medium advisories. The CI scanner policy
correctly returns failure for that finding. This is an upstream dependency
blocker, not a reason to suppress findings. See [CI scope and remediation](ci.md).

No claim is made of complete framework coverage, live penetration testing,
production database validation or legal compliance. Community parser limitations
and parse errors remain explicit. Hosted execution results are recorded in the
repository Actions runs; local results do not substitute for that OS matrix.
