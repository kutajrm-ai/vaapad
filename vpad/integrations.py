"""Opt-in adapters for installed scanners; no auto-install, app execution or fixes."""

import hashlib
import json
import re
import shutil
import tempfile
import time
from pathlib import Path, PurePosixPath

from . import __version__
from .catalog import asset
from .process import environment, run
from .scanner import MAX_FINDINGS, scan
from .snapshot import LANGUAGES, snapshot

TOOLS = {"dependencies": "osv-scanner", "secrets": "gitleaks", "code": "semgrep"}
RUN_STATUSES = {"completed", "partial", "missing_tool", "network_disabled", "no_targets",
                "invalid_repository", "unsupported_version", "error", "invalid_output", "timeout", "output_limit"}
RULES = {r['id']: r for r in json.loads(asset('semgrep-rules.json'))['rules']}


def _executable(name, root):
    found = shutil.which(name)
    if not found:
        return None
    result = Path(found).resolve()
    # Never execute a tool supplied by the repository under assessment.
    if result == root or root in result.parents:
        return None
    return str(result)


def _relative(value, root, known=None):
    if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        raise ValueError("Invalid scanner path.")
    path = Path(value)
    if path.is_absolute():
        path = path.relative_to(root)
    relative = PurePosixPath(path.as_posix())
    if '..' in relative.parts or relative.is_absolute() or not relative.parts:
        raise ValueError("Scanner path escapes its input.")
    result = relative.as_posix()
    if known is not None and result not in known:
        raise ValueError("Scanner returned a path outside selected inputs.")
    return result


def _label(value, pattern=r'[A-Za-z0-9@._/+:~-]{1,200}'):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError("Invalid scanner metadata.")
    return value


def _line(value):
    if type(value) is not int or not 1 <= value <= 1_000_000_000:
        raise ValueError("Invalid scanner line number.")
    return value


def _finding(tool, rule, control, severity, path, line, title, recommendation, **metadata):
    # ID is derived only from allowlisted metadata, never from a matched secret.
    identity_fields = {k: metadata[k] for k in ('commit', 'package', 'package_version', 'ecosystem') if k in metadata}
    identity = json.dumps([tool, rule, path, line, identity_fields], sort_keys=True)
    return {"id": f"{tool}:" + hashlib.sha256(identity.encode()).hexdigest()[:24],
            "rule": rule, "control": control, "severity": severity, "status": "suspected",
            "confidence": "scanner_reported", "scanner": tool, "path": path, "line": line,
            "title": title, "recommendation": recommendation,
            "evidence": "Scanner-reported location; source snippets, secrets and raw diagnostics withheld.",
            "tests": [], **metadata}


def parse_gitleaks(data, root):
    if not isinstance(data, list):
        raise ValueError("Invalid Gitleaks report.")
    results = []
    for item in data:
        commit = _label(item['Commit'], r'[0-9a-f]{40,64}')
        rule = _label(item['RuleID'], r'[A-Za-z0-9._-]{1,120}')
        path, line = _relative(item['File'], root), _line(item['StartLine'])
        results.append(_finding('gitleaks', rule, 'SECURITY-21', 'high', path, line,
                                'Potential secret in committed history',
                                'Confirm the credential and exposure locally. Revoke/rotate confirmed leaked keys; deletion does not revoke them.',
                                commit=commit))
    return results


def parse_semgrep(data, root, known):
    if not isinstance(data, dict) or not isinstance(data.get('results'), list) or not isinstance(data.get('errors'), list):
        raise ValueError("Invalid Semgrep report.")
    paths = data.get('paths')
    if not isinstance(paths, dict) or not isinstance(paths.get('scanned'), list):
        raise ValueError("Missing Semgrep coverage.")
    results = []
    for item in data['results']:
        rule = RULES[item['check_id']]
        path = _relative(item['path'], root, known)
        line = _line(item['start']['line'])
        severity = 'high' if rule['severity'] == 'ERROR' else 'medium'
        # Never copy message, lines, metavars, traces or arbitrary rule metadata.
        results.append(_finding('semgrep', rule['id'], rule['metadata']['control'], severity, path, line,
                                'Code pattern: ' + rule['id'].removeprefix('vpad.'), rule['message'],
                                languages=rule['languages'],
                                **({'framework': rule['metadata']['framework']} if 'framework' in rule['metadata'] else {})))
    scanned = {_relative(p, root, known) for p in paths['scanned']}
    incomplete = bool(data['errors']) or set(known) != scanned or bool(paths.get('skipped'))
    return results, incomplete, len(scanned)


def _severity(vulnerability, groups):
    labels = {'CRITICAL': 'critical', 'HIGH': 'high', 'MODERATE': 'medium', 'MEDIUM': 'medium', 'LOW': 'low'}
    explicit = vulnerability.get('database_specific', {}).get('severity')
    if isinstance(explicit, str) and explicit.upper() in labels:
        return labels[explicit.upper()], 'advisory_label'
    for group in groups:
        if vulnerability['id'] in group.get('ids', []):
            try:
                score = float(group['max_severity'])
                if 0 <= score <= 10:
                    return ('critical' if score >= 9 else 'high' if score >= 7 else 'medium' if score >= 4 else 'low'), 'osv_group_score'
            except (KeyError, TypeError, ValueError):
                pass
    # An unknown severity must not slip below the default gate threshold.
    return 'high', 'unknown_conservative'


def parse_osv(data, root, known):
    if not isinstance(data, dict) or not isinstance(data.get('results'), list):
        raise ValueError("Invalid OSV report.")
    results, inspected = [], set()
    package_count = 0
    for entry in data['results']:
        path = _relative(entry['source']['path'], root, known)
        inspected.add(path)
        for package in entry['packages']:
            package_count += 1
            descriptor = package['package']
            name, version = _label(descriptor['name']), _label(descriptor['version'])
            ecosystem = _label(descriptor['ecosystem'])
            for vulnerability in package.get('vulnerabilities', []):
                advisory = _label(vulnerability['id'], r'[A-Za-z][A-Za-z0-9._-]{1,120}')
                if vulnerability.get('withdrawn'):
                    continue
                severity, severity_source = _severity(vulnerability, package.get('groups', []))
                fixes = set()
                for affected in vulnerability.get('affected', []):
                    identity = affected.get('package', {})
                    if identity.get('name') != name or identity.get('ecosystem') != ecosystem:
                        continue
                    for version_range in affected.get('ranges', []):
                        for event in version_range.get('events', []):
                            if 'fixed' in event:
                                fixes.add(_label(event['fixed']))
                results.append(_finding('osv-scanner', advisory, 'SECURITY-23', severity, path, 1,
                                        'Dependency advisory: ' + advisory,
                                        'Review affected package usage and the advisory; upgrade to a reviewed fixed release and test compatibility.',
                                        package=name, package_version=version, ecosystem=ecosystem,
                                        advisory=advisory, advisory_url='https://osv.dev/' + advisory,
                                        fixed_versions=sorted(fixes), severity_source=severity_source))
    # --all-packages provides source records even when there are no vulnerabilities.
    return results, inspected != set(known), package_count


def _version(executable, kind, cwd, env, timeout):
    args = ['version'] if kind == 'secrets' else ['--version']
    result = run([executable, *args], cwd, env, timeout=min(timeout, 15), max_output=4096)
    if result.status != 'completed':
        return None, result.status
    if result.code != 0:
        return None, 'error'
    match = re.search(rb'(?<![0-9])([0-9]+)\.([0-9]+)\.([0-9]+)', result.output)
    if not match:
        return None, 'unsupported_version'
    version = tuple(int(v) for v in match.groups())
    if version[0] != {'dependencies': 2, 'secrets': 8, 'code': 1}[kind]:
        return None, 'unsupported_version'
    return '.'.join(str(v) for v in version), 'completed'


def _git_scope(root, workspace, env, timeout):
    git = _executable('git', root)
    if not git:
        return None
    top = run([git, '-C', str(root), 'rev-parse', '--show-toplevel'], workspace, env, min(timeout, 5), 8192)
    try:
        if top.status != 'completed' or top.code != 0 or Path(top.output.decode().strip()).resolve() != root:
            return None
    except (UnicodeError, ValueError, OSError):
        return None
    shallow = run([git, '-C', str(root), 'rev-parse', '--is-shallow-repository'], workspace, env, min(timeout, 5), 128)
    if shallow.status != 'completed' or shallow.code != 0 or shallow.output.strip() not in (b'true', b'false'):
        return None
    return shallow.output.strip() == b'true'


def _adapter(kind, root, workspace, allow_network, timeout):
    tool = TOOLS[kind]
    record = {'name': kind, 'tool': tool, 'version': None, 'status': 'error', 'findings': 0,
              'network': kind == 'dependencies', 'coverage': {}}
    if kind == 'dependencies' and not allow_network:
        record['status'] = 'network_disabled'
        return record, []
    executable = _executable(tool, root)
    if not executable:
        record['status'] = 'missing_tool'
        return record, []
    home = workspace / 'home'
    home.mkdir(mode=0o700)
    env = environment(home, network=(kind == 'dependencies'), project=root)
    version, status = _version(executable, kind, workspace, env, timeout)
    if not version:
        record['status'] = status
        return record, []
    record['version'] = version
    target = workspace / 'input'
    target.mkdir(mode=0o700)
    if kind == 'secrets':
        shallow = _git_scope(root, workspace, env, timeout)
        if shallow is None:
            record['status'] = 'invalid_repository'
            return record, []
        record['coverage'] = {'shallow': shallow, 'history': 'locally reachable refs and HEAD',
                              'working_tree': False, 'reflogs_and_unreachable': False}
        config = workspace / 'gitleaks.toml'
        config.write_text('[extend]\nuseDefault = true\n', encoding='utf-8')
        ignore = workspace / 'ignore'
        ignore.mkdir()
        argv = [executable, 'git', str(root), '--config', str(config), '--redact=100',
                '--report-format=json', '--report-path=-', '--exit-code=10', '--no-banner', '--no-color',
                '--ignore-gitleaks-allow', '--gitleaks-ignore-path', str(ignore),
                '--max-decode-depth=0', '--max-archive-depth=0', '--timeout', str(timeout),
                '--log-opts=--all --full-history --no-ext-diff --no-textconv HEAD']
        accepted = {0, 10}
    else:
        selected, coverage = snapshot(root, target, kind)
        record['coverage'] = coverage
        if not selected:
            record['status'] = 'partial' if coverage['truncated'] or coverage['skipped'] else 'no_targets'
            return record, []
        if kind == 'dependencies':
            config = workspace / 'osv-scanner.toml'
            config.write_text('', encoding='utf-8')
            argv = [executable, 'scan', 'source', '--config', str(config), '--format=json', '--all-packages',
                    '--all-vulns', '--no-resolve', '--no-call-analysis=go', '--no-call-analysis=rust', '--verbosity=error']
            argv += ['--lockfile=:' + str(target / name) for name in selected]
            accepted = {0, 1}
        else:
            config = workspace / 'rules.json'
            config.write_text(asset('semgrep-rules.json'), encoding='utf-8')
            # An empty, toolkit-owned ignore file disables Semgrep's implicit test exclusions.
            (target / '.semgrepignore').write_text('', encoding='utf-8')
            argv = [executable, 'scan', '--config', str(config), '--json', '--error', '--metrics=off',
                    '--disable-version-check', '--disable-nosem', '--no-git-ignore', '--no-rewrite-rule-ids',
                    '--oss-only', '--no-autofix', '--jobs=1', '--timeout=5', '--max-target-bytes=1000000',
                    '--project-root', str(target), str(target)]
            accepted = {0, 1}
            record['coverage']['languages'] = sorted(LANGUAGES)
            record['coverage']['rules'] = len(RULES)
    result = run(argv, workspace, env, timeout)
    if result.status != 'completed':
        record['status'] = result.status
        return record, []
    try:
        payload = json.loads(result.output)
        if kind == 'secrets':
            findings = parse_gitleaks(payload, root)
            incomplete = shallow
        elif kind == 'code':
            findings, incomplete, count = parse_semgrep(payload, target, selected)
            record['coverage']['files_analyzed'] = count
        else:
            findings, incomplete, count = parse_osv(payload, target, selected)
            record['coverage']['packages'] = count
        incomplete |= bool(record['coverage'].get('skipped')) or bool(record['coverage'].get('truncated'))
        # Group same-location matches without hashing or copying matched secrets.
        grouped = {}
        for finding in findings:
            if finding['id'] in grouped:
                previous = grouped[finding['id']]
                previous['occurrences'] = previous.get('occurrences', 1) + 1
            else:
                grouped[finding['id']] = finding
        findings = list(grouped.values())
        if len(findings) > MAX_FINDINGS:
            findings = findings[:MAX_FINDINGS]
            record['coverage']['truncated'] = True
            incomplete = True
        # Tool finding exit codes are not process failures, but contradictory output is incomplete.
        if result.code not in accepted:
            record['status'] = 'error'
        elif result.code != 0 and not findings:
            record['status'] = 'partial'
        else:
            record['status'] = 'partial' if incomplete else 'completed'
        record['findings'] = len(findings)
        return record, findings
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        record['status'] = 'invalid_output'
        return record, []


def audit(project, scanners=None, allow_network=False, timeout=60):
    """Run explicit integrations, preserving all unknown controls and tool failures."""
    requested = list(dict.fromkeys(scanners or TOOLS))
    if not requested or any(name not in TOOLS for name in requested):
        raise ValueError("Unknown integration; choose dependencies, secrets or code.")
    if type(timeout) is not int or not 1 <= timeout <= 600:
        raise ValueError("Scanner timeout must be between 1 and 600 seconds.")
    root = Path(project).resolve(strict=True)
    report = scan(root)
    report.update(schema_version=2, tool=f'VAAPAD {__version__}', kind='integrated_source_audit', scanner_runs=[])
    report['scope']['requested_scanners'] = requested
    report['limitations'] = [
        'Scanner findings require review; no missing match verifies a control.',
        'No runtime, hosted database, live infrastructure or exploit tests were performed.',
        'Optional executables must be installed separately. No automatic fixes or package/build scripts run.',
        'Dependency audits require --allow-network and disclose dependency metadata to advisory services.',
        'Code analysis uses bundled language/framework rules in a bounded config-free snapshot; coverage is not comprehensive.',
        'History includes local refs and HEAD only, not unfetched branches, reflogs, unreachable objects or uncommitted changes.',
        'Raw tool output is discarded. Reports contain potentially sensitive paths and dependency names.']
    with tempfile.TemporaryDirectory(prefix='vpad-audit-') as temp:
        for kind in requested:
            workspace = Path(temp) / kind
            workspace.mkdir(mode=0o700)
            started = time.monotonic()
            record, findings = _adapter(kind, root, workspace, allow_network, timeout)
            record['duration_seconds'] = round(time.monotonic() - started, 3)
            report['scanner_runs'].append(record)
            report['findings'].extend(findings)
    hits = {f['control'] for f in report['findings']}
    for control in report['controls']:
        if control['id'] in hits:
            control['status'] = 'suspected'
    return report
