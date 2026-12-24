"""Render reports and conservatively evaluate reviewed release evidence."""

import html
import re
from .catalog import controls

SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
STATUSES = {"suspected", "confirmed", "fixed", "verified", "not_checked", "not_applicable"}


def _cell(value):
    value = html.escape(str(value), quote=True).replace("\n", " ").replace("\r", " ")
    for char in ('\\', '|', '`', '[', ']'):
        value = value.replace(char, '\\' + char)
    return value


def markdown(report):
    lines = ["# VAAPAD local assessment", "", f"Scope: {_cell(report['project'])}",
             f"Commit: {report['commit'] or 'uncommitted'}", f"Date: {report['created_at']}", "",
             f"Files scanned: {report['scope']['files_scanned']}. Findings: {len(report['findings'])}.",
             "All findings below are suspected leads, not confirmed vulnerabilities.",
             "All controls without a lead remain not_checked. This is not a release approval.", "",
             "| Severity | Control | Lead | Location | Recommendation |",
             "| --- | --- | --- | --- | --- |"]
    for f in report["findings"]:
        lines.append("| " + " | ".join(_cell(v) for v in (f['severity'], f['control'], f['title'],
                      f"{f['path']}:{f['line']}", f['recommendation'])) + " |")
    lines += ["", "## Still open", "",
              f"{sum(c['status'] == 'not_checked' for c in report['controls'])} controls not checked; "
              f"{sum(c['status'] == 'suspected' for c in report['controls'])} controls have leads requiring review.",
              "Review the full checklist with the host assistant; run runtime and deployment checks separately.",
              "", "## Coverage limits", ""]
    lines += ["- " + x for x in report['limitations']]
    if report.get('scanner_runs'):
        lines += ['', '## Scanner execution', '', '| Scanner | Version | Status | Leads |', '| --- | --- | --- | --- |']
        for item in report['scanner_runs']:
            lines.append('| ' + ' | '.join(_cell(v) for v in (item['tool'], item['version'] or 'unknown', item['status'], item['findings'])) + ' |')
    if report['scope']['truncated']:
        lines.append("- Scan stopped at a budget limit; coverage is incomplete.")
    if report['scope']['skipped']:
        lines.append(f"- {len(report['scope']['skipped'])} files skipped; see JSON for reasons.")
    return "\n".join(lines) + "\n"


def validate(report):
    if not isinstance(report, dict) or type(report.get('schema_version')) is not int or report['schema_version'] not in {1, 2}:
        raise ValueError("Unsupported or missing report schema_version.")
    if not isinstance(report.get("findings"), list) or not isinstance(report.get("controls"), list):
        raise ValueError("Report must contain findings and controls arrays.")
    expected = {c['id'] for c in controls()}
    actual = [c.get('id') for c in report['controls'] if isinstance(c, dict)]
    if len(actual) != len(expected) or any(not isinstance(x, str) for x in actual) or set(actual) != expected:
        raise ValueError("Report must contain each current control exactly once.")
    seen = set()
    for item in report['controls'] + report['findings']:
        if not isinstance(item, dict) or not isinstance(item.get('status'), str) or item['status'] not in STATUSES:
            raise ValueError("Invalid finding/control status.")
        if item['status'] in {'fixed', 'verified'}:
            if not isinstance(item.get('evidence'), str) or not item['evidence'].strip() or not isinstance(item.get('tests'), list) or not item['tests']:
                raise ValueError("Verified/fixed items require evidence and nonempty tests.")
            for test in item['tests']:
                if not isinstance(test, dict) or any(not isinstance(test.get(k), str) or not test[k].strip()
                                                     for k in ('command', 'expected', 'actual')) or test.get('result') != 'pass':
                    raise ValueError("Verified/fixed items require passing tests with command, expected and actual outcomes.")
        if item['status'] == 'not_applicable':
            if not isinstance(item.get('justification'), str) or not item['justification'].strip():
                raise ValueError("Not-applicable items require justification.")
    for f in report['findings']:
        if not isinstance(f.get('severity'), str) or f['severity'] not in SEVERITY or not isinstance(f.get('control'), str) or f['control'] not in expected:
            raise ValueError("Invalid severity or control reference.")
        if not isinstance(f.get('id'), str) or not f['id'] or f['id'] in seen:
            raise ValueError("Findings require unique nonempty IDs.")
        seen.add(f['id'])
    if not isinstance(report.get('scope'), dict) or type(report['scope'].get('truncated')) is not bool:
        raise ValueError("Report must declare whether scope was truncated.")
    if report['schema_version'] == 2 or report.get('kind') == 'integrated_source_audit' or 'scanner_runs' in report or 'requested_scanners' in report['scope']:
        from .integrations import RUN_STATUSES, TOOLS
        if report['schema_version'] != 2:
            raise ValueError("Integrated reports require schema version 2; do not downgrade scanner evidence.")
        requested = report['scope'].get('requested_scanners')
        runs = report.get('scanner_runs')
        if not isinstance(requested, list) or not requested or any(not isinstance(x, str) or x not in TOOLS for x in requested):
            raise ValueError("Integrated reports must identify requested scanners.")
        if len(set(requested)) != len(requested) or not isinstance(runs, list) or len(runs) != len(requested):
            raise ValueError("Every requested scanner needs exactly one execution record.")
        names = []
        for item in runs:
            if not isinstance(item, dict) or not isinstance(item.get('status'), str) or item['status'] not in RUN_STATUSES:
                raise ValueError("Invalid scanner execution record.")
            name = item.get('name')
            if not isinstance(name, str) or name not in TOOLS or item.get('tool') != TOOLS[name]:
                raise ValueError("Invalid scanner identity.")
            if not isinstance(item.get('coverage'), dict):
                raise ValueError("Missing scanner coverage.")
            if type(item.get('findings')) is not int or item['findings'] < 0:
                raise ValueError("Invalid scanner finding count.")
            if item['status'] == 'completed' and (not isinstance(item.get('version'), str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', item['version'])):
                raise ValueError("Completed scanners require a version.")
            if item['status'] == 'completed' and (item['coverage'].get('truncated') or item['coverage'].get('shallow') or item['coverage'].get('skipped')):
                raise ValueError("Incomplete scanner coverage cannot be marked completed.")
            names.append(name)
        if set(names) != set(requested):
            raise ValueError("Requested scanner execution records do not match.")


def gate(report, fail_on="high", strict=True):
    validate(report)
    reasons = []
    if report['scope']['truncated']:
        reasons.append("Scan coverage was truncated.")
    failed = [s for s in report.get('scanner_runs', []) if s['status'] != 'completed']
    if failed:
        reasons.append(f"{len(failed)} requested scanner integrations are incomplete or unavailable.")
    active = [f for f in report['findings'] if f['status'] in {'suspected', 'confirmed', 'not_checked'}
              and SEVERITY[f['severity']] >= SEVERITY[fail_on]]
    if active:
        reasons.append(f"{len(active)} unresolved findings at or above {fail_on}.")
    if strict:
        incomplete = [c for c in report['controls'] if c['status'] not in {'verified', 'fixed', 'not_applicable'}]
        if incomplete:
            reasons.append(f"{len(incomplete)} controls lack reviewed verification/applicability evidence.")
    return reasons
