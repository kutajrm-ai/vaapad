"""Render reports and conservatively evaluate reviewed release evidence."""

from .catalog import controls

SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
STATUSES = {"suspected", "confirmed", "fixed", "verified", "not_checked", "not_applicable"}


def _cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def markdown(report):
    lines = ["# VAAPAD local assessment", "", f"Scope: `{_cell(report['project'])}`",
             f"Commit: {report['commit'] or 'uncommitted'}", f"Date: {report['created_at']}", "",
             f"Files scanned: {report['scope']['files_scanned']}. Findings: {len(report['findings'])}.",
             "All findings below are suspected heuristic leads, not confirmed vulnerabilities.",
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
    if report['scope']['truncated']:
        lines.append("- Scan stopped at a budget limit; coverage is incomplete.")
    if report['scope']['skipped']:
        lines.append(f"- {len(report['scope']['skipped'])} files skipped; see JSON for reasons.")
    return "\n".join(lines) + "\n"


def validate(report):
    if not isinstance(report, dict) or report.get("schema_version") != 1:
        raise ValueError("Unsupported or missing report schema_version.")
    if not isinstance(report.get("findings"), list) or not isinstance(report.get("controls"), list):
        raise ValueError("Report must contain findings and controls arrays.")
    expected = {c['id'] for c in controls()}
    actual = [c.get('id') for c in report['controls'] if isinstance(c, dict)]
    if len(actual) != len(expected) or set(actual) != expected:
        raise ValueError("Report must contain each current control exactly once.")
    seen = set()
    for item in report['controls'] + report['findings']:
        if not isinstance(item, dict) or item.get('status') not in STATUSES:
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
        if f.get('severity') not in SEVERITY or f.get('control') not in expected:
            raise ValueError("Invalid severity or control reference.")
        if not isinstance(f.get('id'), str) or not f['id'] or f['id'] in seen:
            raise ValueError("Findings require unique nonempty IDs.")
        seen.add(f['id'])
    if not isinstance(report.get('scope'), dict) or type(report['scope'].get('truncated')) is not bool:
        raise ValueError("Report must declare whether scope was truncated.")


def gate(report, fail_on="high", strict=True):
    validate(report)
    reasons = []
    if report['scope']['truncated']:
        reasons.append("Scan coverage was truncated.")
    active = [f for f in report['findings'] if f['status'] in {'suspected', 'confirmed', 'not_checked'}
              and SEVERITY[f['severity']] >= SEVERITY[fail_on]]
    if active:
        reasons.append(f"{len(active)} unresolved findings at or above {fail_on}.")
    if strict:
        incomplete = [c for c in report['controls'] if c['status'] not in {'verified', 'fixed', 'not_applicable'}]
        if incomplete:
            reasons.append(f"{len(incomplete)} controls lack reviewed verification/applicability evidence.")
    return reasons
