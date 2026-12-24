# Architecture

```mermaid
flowchart TD
    A[User: VPAD command] --> B[Host AI coding assistant]
    B --> C[VAAPAD protocol and mode catalog]
    C --> D[Relevant starting controls and design guidance]
    D --> E[Read app code and assess evidence]
    E --> F[Assessment and open questions]
    F --> G[Authorized local fixes and tests]
    G --> H[Report and deployment handoff]
    I[Optional Python CLI] --> J[Private local instructions or source lead scan]
    J --> E
    H --> K[Evidence gate on supplied report]
```

The current implementation has two layers:

1. **Portable workflows.** `SKILL.md` routes user commands to a JSON mode catalog.
   The protocol defines evidence, boundaries, implementation behavior and report
   expectations. Design files add Apple, Material 3 or existing-brand guidance.
   The host assistant supplies reasoning, code tools, runtime access and changes.
2. **Local tools.** The standard-library Python CLI prints briefs, installs private
   project instructions, performs bounded source heuristics and validates reports.
   It does not call models or execute app code. `scan` only reads the Git commit
   in a subprocess; opt-in `audit` adds installed scanner subprocesses with fixed
   arguments, sanitized environments, private snapshots, deadlines, output caps
   and allowlisted report normalization.

## Scanner boundaries

The scanner currently has 13 regex rules for private-key markers, selected
provider token patterns, sensitive public env names, browser token storage,
debug flags, wildcard CORS, raw HTML sinks, sensitive logs, disabled TLS checks,
disabled RLS, directory indexes, removed focus outlines and interpolated SQL.
An additional local-file check notes `.env` presence without opening the file.
These are illustrative leads, not comprehensive secret or vulnerability scanners.

It inspects supported UTF-8 source/config extensions and selected server config
filenames, up to 1 MB per file, 25 MB total, 10,000 considered files and 2,000
findings. Generated/vendor directories and `.vpad` are excluded. Binary files,
unsupported formats, unreadable files and oversized files are not inspected.
Symlinks and nonregular files are not followed/read. Read budgets and coverage
limits appear in reports; skipped symlink directories are excluded from the walk.
No network requests occur in `scan`. `audit` adds the integrations described below.

## Implemented integrations in 0.2

- OSV-Scanner 2.x reads copied lockfiles. No transitive resolution or call-graph
  analysis runs. Network access for advisory metadata requires `--allow-network`.
- Gitleaks 8.x checks committed history across local refs and HEAD with built-in
  rules, full redaction and toolkit-owned configuration. It rejects a nested
  target directory that would widen scope to its parent repository. Shallow
  clones produce partial coverage. Uncommitted changes use the separate heuristics.
- Semgrep 1.x analyzes a config-free source snapshot with 32 original rules across
  12 languages and selected frameworks. It uses the community engine with
  metrics/version checks off and no remote configuration, credential validation
  or automatic fixes. Default implicit test exclusions are overridden.

`vpad/process.py` bounds time and captured stdout and discards stderr; POSIX
process groups and Windows taskkill handle process-tree cancellation. Versions
are probed separately with at most 15 seconds; Git preflight calls get 5 seconds.
`vpad/snapshot.py` copies only regular supported files and excludes target scanner
configuration. Raw output and private snapshots are removed after normalization.
No application package/install/build scripts are invoked. These controls are not
an OS network, filesystem or process sandbox. See [detailed limits](scanners.md).

## Extension design

Each domain adapter should define prerequisites, safe scope, tool versions,
execution budget, redaction, evidence normalization and failure behavior. Prefer
established tools for secret history, dependency advisories, semantic analysis,
accessibility and runtime testing. Adapters should run without production
credentials by default. Do not execute arbitrary commands from target config.

The v0.4 core has no database, auth service, web dashboard, billing service, AI
provider integration, background worker, autonomous pentest engine or automatic
code patcher. Those capabilities require their own design and verification;
the mode names do not imply they are built into the CLI.

## Host-assisted role runtime in 0.4

`vpad/data/agents.json` defines 16 role contracts. `vpad/project.py` discovers
bounded source inputs and hashes supported files, including bounded image/font
assets. `vpad/webchecks.py` adds static HTML leads. `vpad/agents.py` routes discovery
and scanner results to private role sessions and draft artifacts. `vpad/completion.py`
validates host evidence, required checks, current hashes and implementation records.
`run ALL` shares one discovery/scan across 16 assessment-only child sessions.

This is an executable preparation/evidence layer around host-assistant workflows,
not an autonomous model runtime. No provider credentials, unrestricted target
command runner or automatic production writes are introduced. See [role contracts](agents.md).
