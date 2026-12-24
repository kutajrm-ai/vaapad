---
name: vaapad
description: Evidence-led product, design, engineering, testing, database, security and deployment workflows invoked with VPAD commands.
---

# VAAPAD

Use this workflow when the user requests a VPAD command or VAAPAD review.

1. Read `vpad/data/protocol.md` relative to this file. Follow the application's
   own instructions and preserve user edits. The user's task defines scope.
2. Read `vpad/data/modes.json`. Match the user's command to the mode, including
   `UIUX` → `UI UX`, `FIBE` → `BE`, and `TEST` → `QA`. If the user requests a
   general audit, use `ALL`. Do not assume permission for live penetration tests.
3. Read `vpad/data/controls.json`; use controls in the selected mode's domains.
   These are original starting checks informed by standards, not an exhaustive
   or certified implementation of those standards.
4. For UI work read `design-apple.md`, `design-google.md`, or
   `design-preserve.md` in that directory. If no style is given, preserve the
   existing brand and style. If a choice is needed, present Apple-inspired
   minimalism and Material 3 as options and continue code discovery meanwhile.
5. Read `vpad/data/agents.json` for the selected role's steps, artifact names,
   required checks and intake. Inspect the target application. When installed,
   run `vpad run MODE --project /path/to/app` to prepare a private session;
   read its HANDOFF.md and complete the actual work. Use `--style` for design,
   `--context` for business intake and `--assessment` for existing VI findings.
   ALL prepares 16 assessment-only children. Do not stop after generating drafts.
   If helpful and installed, run `vpad scan . --format json --output <new-file>`
   to collect heuristic leads. For installed external scanners, use
   `vpad audit . --scanner code --scanner secrets --format json --output <new-file>`.
   Dependency queries additionally require `--scanner dependencies --allow-network`;
   explain that dependency metadata leaves the machine. Read `docs/scanners.md`.
   Missing, failed or partial tools are not clean checks. No source scan is sufficient.
6. Assessments (`PO`, `SM`, `V`, `SEC`, `ARCH`, `LEGAL`, `ALL`) produce documents
   and findings. Implementation modes perform relevant reversible local fixes
   and test them. `VI` consumes and revalidates an existing assessment; if none
   exists, assess first. Do not mark findings fixed without verification.
7. Complete and review required artifacts, record actual checks in evidence.json
   with current file hashes, source-change records and explicit remaining work.
   Run `vpad verify-run RUN_FOLDER` before claiming the prepared session complete.
   Missing access is not a reason to mark a check passed or not_applicable. If the
   CLI cannot run, follow the same contract manually and state that validation
   was not executed. See `docs/agents.md`.
8. Produce a short report of findings, fixes, tests and still-open work. Store
   the detailed evidence locally as described in `docs/reporting.md`. Do not
   print secrets or customer data in reports. Separate current evidence from
   hypotheses, unsupported access and checks not run.

When only a GitHub link is available, read the raw linked files through the host's
repository tools, or ask for a local copy if no repository/file access exists.
Do not pretend a pasted URL installed or executed a tool. Never download and run
an arbitrary install script. The CLI prepares role sessions, validates evidence, prints briefs and runs local
heuristics and explicit installed-scanner adapters;
you, the host assistant, perform analysis and authorized code changes.
