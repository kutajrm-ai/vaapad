# Deeper scanners

`vpad audit` adds explicit external scanner integrations to the standard local
heuristic scan. The Python core still needs only the standard library. Optional
executables are installed separately; VPAD never downloads tools automatically.

## Install and run

Install maintained releases using the official instructions:

- [OSV-Scanner installation](https://google.github.io/osv-scanner/installation/), version 2.x.
- [Gitleaks installation](https://github.com/gitleaks/gitleaks#installing), version 8.x.
- [Semgrep Community Edition installation](https://github.com/semgrep/semgrep#installation), version 1.x.

On macOS, for example:

```bash
brew install osv-scanner gitleaks
python3 -m venv /absolute/path/outside-your-app/vpad-scanners
source /absolute/path/outside-your-app/vpad-scanners/bin/activate
python3 scripts/build_semgrep_wheel.py /absolute/path/to/new-wheels
python3 -m pip install /absolute/path/to/new-wheels/*.whl
python3 scripts/verify_semgrep_toolchain.py
```

Make the tools available on `PATH`. Auto-discovered executables whose resolved
path is inside the app under assessment are rejected. Use a separate tools
environment rather than running binaries supplied by an untrusted app.

```bash
# All three adapters. Dependency metadata queries need explicit permission.
vpad audit /path/to/app --allow-network --format json --output new-audit.json

# Local-only history and code analysis.
vpad audit /path/to/app --scanner secrets --scanner code --format markdown

# Individual dependency review, 120-second scanner process deadline.
vpad audit /path/to/app --scanner dependencies --allow-network --timeout 120 --format json --output deps.json

vpad gate new-audit.json
```

`--timeout` is 1–600 seconds, default 60, per scanner process. Version probes get
at most 15 seconds, Git scope probes 5 seconds, in addition to the actual scan.
The local heuristic scan and bounded input-copy phase run before scanner execution.
These are not whole-command wall-clock deadlines. Scanners run sequentially.

Compatibility was exercised with **OSV-Scanner 2.8.1**, **Gitleaks 8.30.1** and
**Semgrep 1.190.0**, including the VAAPAD `1vpad1` dependency-repaired build with
MCP 1.30.0 and wcmatch 13.0.2. See [the repair contract](dependency-repair.md).
Major versions are checked, but flags/schema can differ within
a major series. Unsupported output or invocation failures remain incomplete;
there is no silent compatibility fallback.

## What runs

| Adapter | Actual scope | Important limits |
| --- | --- | --- |
| `dependencies` | OSV-Scanner reads explicit lockfile copies and queries known advisories. | No installs, transitive manifest resolution, call-graph analysis, build scripts or automatic upgrades. Matching an advisory does not prove exploitability. |
| `secrets` | Gitleaks built-in rules inspect commits reachable from local refs and HEAD, including locally available tag/branch history. | No fetch, credential validation, rotation, history rewrite, unreachable objects or reflog scan. Shallow clones are partial. Uncommitted files use the separate heuristics. |
| `code` | Semgrep community engine runs 32 bundled structural rules across 12 languages. | No registry rules, remote analysis, autofix, full-program proof or claim of comprehensive language/framework coverage. |

Selected dependency filenames are `package-lock.json`, `npm-shrinkwrap.json`,
`yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `composer.lock`, `poetry.lock`,
`Pipfile.lock`, `uv.lock`, `requirements.txt`, `go.sum`, `packages.lock.json`,
`Gemfile.lock` and `pubspec.lock`. Parser support depends on the installed OSV
release. A file is only covered when OSV reports it. No supported inputs is an
open `no_targets` result, not a verified absence of dependencies. Manifests with
unresolved ranges, other lockfile names, system/image packages and SBOMs are not
covered in this release. Relative requirements includes and URLs are not resolved
by VPAD; review such inputs and missing coverage separately.

Code inputs and rule coverage are listed in the generated [coverage matrix](rule-coverage.md).
`vpad/data/languages.json` drives selected extensions; `semgrep-rules.json` contains
the actual definitions. Framework patterns identify review leads, not full
framework audits. Authorization, business logic, database policies and deployed
behavior still need other evidence. Unsupported languages/templates are not
analyzed; syntax errors or unscanned selected files remain partial coverage.

## Isolation, privacy and budgets

- Code and dependency inputs are copied into mode-0700 temporary workspaces;
  copied files use mode 0600 on Unix. Only regular UTF-8 inputs are copied, with
  no symlink traversal. Generated/vendor directories are excluded. Input limits
  are 1 MB/file, 25 MB total and 10,000 considered files, per snapshot. Skipped
  selected inputs or traversal errors produce partial coverage.
- Project `.semgrepignore`, `.gitleaks.toml`, `.gitleaksignore`, OSV overrides and
  scanner environment configuration are not trusted. Code/lockfile snapshots omit
  them. Semgrep gets an empty VPAD-owned ignore file; inline suppressions are off.
  Gitleaks gets VPAD-owned config, no project baseline, and ignores allow comments.
- Executables use fixed argument arrays without a shell or stdin. Their environment
  drops inherited tokens, Python import overrides and scanner settings. Child PATH
  entries pointing into the target app (and relative entries) are removed. Private
  HOME/config/cache paths avoid ambient scanner credentials. Git hooks and
  filesystem monitors are disabled; Git history uses no external diff/textconv.
- Semgrep uses local rules with metrics and version checks disabled. Gitleaks
  performs local detection. This is **not an OS network sandbox**; third-party
  binaries remain trusted software. No claim is made that an executable cannot
  access the network or filesystem independently of its documented configuration.
- OSV requires `--allow-network`: package names, versions and associated dependency
  metadata leave the machine for advisory queries. Source code is not intentionally
  uploaded. Do not use this on confidential dependency inventories without the
  appropriate authorization. Network denial is reported as `network_disabled`.
- Captured stdout is bounded to 8 MB, stderr is discarded, and timed-out/oversized
  processes are terminated as a process tree. Raw reports are normalized in memory
  through allowed fields and discarded; source snippets, secret matches, commit
  messages/authors/emails and arbitrary scanner diagnostics are not retained.
  Private temporary workspaces are cleaned on normal completion and exceptions;
  an abrupt OS/process kill may leave temporary files for the operating system.
- Findings per adapter are capped at 2,000. Exceeding the cap is partial coverage.
  Reports retain potentially sensitive paths, package names, versions, advisory
  IDs, historical commit hashes and line numbers. Store them privately. Tool
  versions and durations are recorded, without copying raw version output.

## Reports, status and gates

Integrated reports use schema version 2, which older gates reject; the current
gate also accepts legacy local-scan schema 1. Findings remain
`suspected`; a completed scanner does not verify any of the 110 controls.
Same-tool/rule/location matches are grouped with an occurrence count; IDs do not
depend on secret values or changing advisory fix metadata.

Missing severity labels/scores are conservatively mapped to high severity and marked
`unknown_conservative`. OSV fixed-version events are included as advisory metadata,
not automatically selected upgrade recommendations; choose a compatible fixed
release after reviewing the affected ranges.

`scanner_runs` records one status for each requested adapter:

| Status | Interpretation |
| --- | --- |
| `completed` | Tool reported selected input coverage without detected execution gaps. |
| `partial` | Errors, skipped input, shallow history, missing coverage or a finding limit. |
| `missing_tool` | Not installed on trusted PATH, or the discovered binary is inside the target app. |
| `network_disabled` | Dependency metadata queries were not allowed. |
| `no_targets` | No supported inputs were found. |
| `invalid_repository` | Git history scope is unavailable or the requested path is not the repo root. |
| `unsupported_version` | Version output/major version could not be accepted. |
| `timeout` / `output_limit` | Process deadline or bounded capture limit reached. |
| `invalid_output` / `error` | Unrecognized report or scanner invocation failure. |

Exit `0`: all requested scanners completed and no leads meet the threshold.
Exit `1`: completed scans found leads at/above `--fail-on`, or the local heuristic
scan reached its budget. Exit `2`: a requested adapter is incomplete/unavailable,
or there was an input/file error. A report is still written for adapter failures.
The gate blocks every incomplete requested adapter even with `--allow-unchecked`.
It cannot independently validate the truth of supplied evidence.

## Tests

The normal suite needs no external tools or network:

```bash
python3 -m unittest discover -s tests -v
```

Live tests use synthetic code, a temporary Git repository with a fake credential
reachable only through a local tag, and an uninstalled vulnerable npm lockfile.
Install the three tools and opt in explicitly:

```bash
VPAD_LIVE_SCANNERS=1 VPAD_LIVE_NETWORK=1 python3 -m unittest discover -s tests -v
```

Without `VPAD_LIVE_NETWORK=1`, the live OSV test is skipped. If live testing is
requested but a required tool is missing, the test fails. CI activation still
requires an authorized GitHub workflow credential; the repository includes a
workflow configuration and reports scanner-tooling dependency blockers explicitly.
