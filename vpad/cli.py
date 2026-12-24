"""Portable CLI with offline heuristics and explicit external scanner adapters."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .catalog import asset, brief, controls, mode_name, modes
from .report import SEVERITY, gate, markdown
from .scanner import scan
from .integrations import TOOLS, audit
from .agents import prepare
from .completion import verify_run
from .storage import write_private as _write_private


def initialize(project):
    root = Path(project).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Project must be a directory.")
    target = root / ".vpad"
    if target.exists() or target.is_symlink():
        raise ValueError(".vpad already exists; nothing was overwritten. Review it before replacing it.")
    target.mkdir(mode=0o700)
    _write_private(target / "README.md", "# VAAPAD workspace\n\nRead INSTRUCTIONS.md in your AI coding assistant, "
                   "then use VPAD commands. Exclude this directory from version control.\n")
    _write_private(target / "INSTRUCTIONS.md", asset("protocol.md") + "\n## Command briefs\n" +
                   "\n".join(f"- VPAD {mode}: modes/{mode.replace(' ', '-')}.md" for mode in modes()))
    for mode in modes():
        _write_private(target / "modes" / f"{mode.replace(' ', '-')}.md", brief(mode))
    _write_private(target / "checklist.json", json.dumps(controls(), indent=2) + "\n")
    _write_private(target / ".gitignore", "*\n")
    _write_private(target / "context.example.json", json.dumps({
        "legal_entity": None, "contact": None, "operating_countries": [], "customer_countries": [],
        "product_description": None, "platforms": [], "data_categories": [], "processors": [],
        "cookies_and_sdks": [], "payments": None, "age_groups": [], "live_testing_scope": None,
        "design_style": "preserve", "note": "Fill in locally; never add credentials or personal records."}, indent=2) + "\n")
    return target


def parser():
    p = argparse.ArgumentParser(prog="vpad", description="VAAPAD — local checks and AI production-readiness workflows.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("list", help="List AI workflow commands")
    init = sub.add_parser("init", help="Create private .vpad instructions in an existing app; never overwrites files")
    init.add_argument("project", nargs="?", default=".")
    prompt = sub.add_parser("prompt", help="Print an execution brief for your coding assistant")
    prompt.add_argument("mode", nargs="+", help="PO, UI UX, V, VI, FE, BE, etc.")
    prompt.add_argument("--style", choices=["preserve", "apple", "google"], default="preserve")
    prompt.add_argument("--output", help="Create a new private Markdown file")
    check = sub.add_parser("scan", help="Read-only source heuristics; never marks an app secure")
    check.add_argument("project", nargs="?", default=".")
    check.add_argument("--domain", action="append", help="Limit to a domain; repeat for multiple domains")
    check.add_argument("--format", choices=["json", "markdown"], default="markdown")
    check.add_argument("--output", help="Create a new private report file (no overwrite)")
    check.add_argument("--fail-on", choices=SEVERITY, default="high")
    deep = sub.add_parser("audit", help="Run installed dependency, Git-history and code scanners")
    deep.add_argument("project", nargs="?", default=".")
    deep.add_argument("--scanner", action="append", choices=TOOLS, help="Repeat to select integrations; default: all three")
    deep.add_argument("--allow-network", action="store_true", help="Allow dependency metadata queries to OSV advisory services")
    deep.add_argument("--timeout", type=int, default=60, help="Per-tool process deadline in seconds (1–600)")
    deep.add_argument("--format", choices=["json", "markdown"], default="markdown")
    deep.add_argument("--output", help="Create a new private report file (no overwrite)")
    deep.add_argument("--fail-on", choices=SEVERITY, default="high")
    run = sub.add_parser("run", help="Prepare a role session; the host assistant completes the work")
    run.add_argument("mode", nargs="+")
    run.add_argument("--project", default=".")
    run.add_argument("--output", help="Create a new private run directory")
    run.add_argument("--style", choices=["preserve", "apple", "google"], default="preserve")
    run.add_argument("--context", help="Local business-intake JSON; never credentials or customer records")
    run.add_argument("--assessment", help="Existing same-project assessment to revalidate, especially for VI")
    run.add_argument("--scanner", action="append", choices=TOOLS)
    run.add_argument("--allow-network", action="store_true")
    run.add_argument("--timeout", type=int, default=60)
    verify = sub.add_parser("verify-run", help="Validate reviewed role artifacts, checks and current file hashes")
    verify.add_argument("run_folder")
    verify.add_argument("--project", help="Required scope when the run is outside project/.vpad")
    verify.add_argument("--evidence", help="Alternative local evidence JSON")
    verify.add_argument("--format", choices=["json", "text"], default="text")
    release = sub.add_parser("gate", help="Validate reviewed JSON report; unknown controls block by default")
    release.add_argument("report")
    release.add_argument("--fail-on", choices=SEVERITY, default="high")
    release.add_argument("--allow-unchecked", action="store_true", help="Triage only: ignore unreviewed controls; never implies release approval")
    return p


def main(argv=None):
    # Windows redirected consoles can use a legacy encoding even though report
    # files and GitHub Actions log ingestion use UTF-8.
    if sys.platform == 'win32':
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, 'reconfigure'):
                stream.reconfigure(encoding='utf-8', errors='replace')
    argv = list(sys.argv[1:] if argv is None else argv)
    known = {"list", "init", "prompt", "scan", "audit", "gate", "run", "verify-run", "-h", "--help", "--version"}
    # Natural aliases are briefs, including V; only 'scan' executes heuristics.
    if argv and argv[0] not in known:
        argv.insert(0, "prompt")
    p = parser()
    args = p.parse_args(argv)
    try:
        if args.action == "list":
            print("VAAPAD: 16 host-assistant roles plus ALL assessment (no model is called by the CLI):\n")
            for key, spec in modes().items():
                print(f"VPAD {key:7} {spec['title']}")
            print("\nUse vpad run MODE --project APP to prepare a session; vpad verify-run checks completion evidence.")
            print("\nAliases: UIUX → UI UX; FIBE → BE. Styles: preserve, apple, google.")
            return 0
        if args.action == "init":
            target = initialize(args.project)
            print(f"Created {target}. Read .vpad/INSTRUCTIONS.md in your coding assistant. No application code changed.")
            return 0
        if args.action == "prompt":
            content = brief(mode_name(" ".join(args.mode)), args.style)
            if args.output:
                _write_private(args.output, content)
                print(f"Created {args.output}.")
            else:
                print(content, end="")
            return 0
        if args.action == "run":
            folder, manifest = prepare(" ".join(args.mode), args.project, output=args.output,
                                       style=args.style, context=args.context, assessment=args.assessment,
                                       scanners=args.scanner, allow_network=args.allow_network, timeout=args.timeout)
            print(f"Prepared VPAD {manifest['mode']}: {folder} ({manifest['state']}).")
            print("Host assistant work remains. Read HANDOFF.md; preparation is not completion.")
            return 0
        if args.action == "verify-run":
            result = verify_run(args.run_folder, project=args.project, evidence=args.evidence)
            if args.format == 'json':
                print(json.dumps(result, indent=2))
            else:
                print("Evidence complete." if result['complete'] else "INCOMPLETE")
                for reason in result['reasons']:
                    print('- ' + reason)
                print("Checks supplied evidence and file consistency; not independent proof of quality or safety.")
            return 0 if result['complete'] else 1
        if args.action in {"scan", "audit"}:
            report = (scan(args.project, args.domain) if args.action == 'scan' else
                      audit(args.project, args.scanner, args.allow_network, args.timeout))
            content = json.dumps(report, indent=2) + "\n" if args.format == "json" else markdown(report)
            if args.output:
                _write_private(args.output, content)
                print(f"Created {args.output}. {len(report['findings'])} suspected leads; runtime checks remain open.")
            else:
                print(content, end="")
            if any(s['status'] != 'completed' for s in report.get('scanner_runs', [])):
                print("vpad: Requested scanners did not complete; inspect scanner_runs in the report.", file=sys.stderr)
                return 2
            return int(report['scope']['truncated'] or any(SEVERITY[f['severity']] >= SEVERITY[args.fail_on]
                                                         for f in report['findings']))
        if args.action == "gate":
            path = Path(args.report)
            if path.stat().st_size > 10_000_000:
                raise ValueError("Report exceeds 10 MB limit.")
            reasons = gate(json.loads(path.read_text(encoding="utf-8")), args.fail_on, not args.allow_unchecked)
            if reasons:
                print("BLOCKED\n" + "\n".join("- " + x for x in reasons))
                return 1
            print("Evidence gate satisfied for supplied report. This does not establish security or legal compliance."
                  if not args.allow_unchecked else "Triage threshold satisfied. Unchecked controls were ignored; this is not release approval.")
            return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        # Do not print exception values, which could contain user data or secrets.
        messages = {FileExistsError: "Output already exists; choose a new path. Nothing was overwritten.",
                    FileNotFoundError: "The requested project or report does not exist.",
                    PermissionError: "Permission denied for the requested file."}
        safe = messages.get(type(exc))
        # Only locally authored validation messages can be shown; JSON decode errors may contain data.
        if safe is None and type(exc) is ValueError:
            safe = str(exc)
        print("vpad: " + (safe or "Invalid input or file operation failed; check format and access."), file=sys.stderr)
        return 2
    return 0
