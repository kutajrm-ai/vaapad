"""Validate host-assistant evidence against a prepared role and current files."""

import re
from pathlib import Path, PurePosixPath

from .agents import _missing_context, _read_json, profiles
from .catalog import mode_name
from .project import digest, discover, read_regular
from .report import validate


def _contained(root, relative):
    if not isinstance(relative, str) or not relative or '\\' in relative or ':' in relative:
        raise ValueError('Evidence paths must be relative local paths.')
    parts = PurePosixPath(relative)
    if parts.is_absolute() or '..' in parts.parts:
        raise ValueError('Evidence path escapes its scope.')
    path = root / relative
    for ancestor in [path, *path.parents]:
        if ancestor == root:
            break
        if ancestor.is_symlink():
            raise ValueError('Evidence must not traverse symbolic links.')
    if root not in path.resolve().parents:
        raise ValueError('Evidence path escapes its scope.')
    return path


def _references(items, project, artifacts):
    if not isinstance(items, list) or not items:
        return False
    for item in items:
        if not isinstance(item, dict) or item.get('scope') not in {'project', 'artifact'}:
            return False
        root = project if item['scope'] == 'project' else artifacts
        path = _contained(root, item.get('path'))
        if path.name.startswith('.env') or path.suffix in {'.pem', '.key', '.p12', '.pfx'}:
            return False
        if item.get('sha256') != digest(read_regular(path)):
            return False
        if type(item.get('line', 1)) is not int or item.get('line', 1) < 1:
            return False
    return True


def _project_scope(folder, manifest, project):
    if project is None:
        found = next((p.parent for p in folder.parents if p.name == '.vpad'), None)
        if found is None:
            raise ValueError('External run folders require an explicit --project scope.')
        project = found
    root = Path(project).resolve(strict=True)
    if Path(manifest['project']).resolve() != root:
        raise ValueError('Run project does not match the authorized project scope.')
    return root


def verify_run(run_folder, *, project=None, evidence=None):
    folder = Path(run_folder).resolve(strict=True)
    manifest = _read_json(_contained(folder, 'run.json'))
    if not isinstance(manifest, dict) or manifest.get('agent_session_version') != 1:
        raise ValueError('Unsupported agent session format.')
    mode = mode_name(manifest.get('mode', ''))
    if not re.fullmatch(r'[0-9a-f]{32}', manifest.get('run_id', '')):
        raise ValueError('Invalid agent session identity.')
    root = _project_scope(folder, manifest, project)
    if mode == 'ALL':
        expected = {name: name.replace(' ', '-') for name in profiles()}
        if manifest.get('children') != expected:
            raise ValueError('ALL must contain each specialized role exactly once.')
        children = {}
        for child, name in expected.items():
            child_folder = _contained(folder, name)
            child_manifest = _read_json(_contained(child_folder, 'run.json'))
            if not isinstance(child_manifest, dict):
                raise ValueError('Invalid child manifest.')
            if child_manifest.get('mode') != child or child_manifest.get('parent_run_id') != manifest['run_id'] or not child_manifest.get('assessment_only'):
                raise ValueError('ALL child scope or identity is invalid.')
            children[child] = verify_run(child_folder, project=root)
        return {'mode': 'ALL', 'run_id': manifest['run_id'],
                'complete': all(c['complete'] for c in children.values()), 'children': children,
                'reasons': ['One or more role sessions remain incomplete.'] if any(not c['complete'] for c in children.values()) else []}
    profile = profiles()[mode]
    reasons = []
    context = _read_json(_contained(folder, 'context.json'))
    if _missing_context(profile, context):
        reasons.append('Required business context is missing; prepare a new run with completed intake.')
    expected_kind = 'assessment' if manifest.get('assessment_only') else profile['kind']
    if manifest.get('kind') != expected_kind:
        raise ValueError('Role execution kind does not match its contract.')
    if manifest.get('artifacts') != list(profile['artifacts']):
        raise ValueError('Role artifacts do not match the current contract.')
    report = _read_json(_contained(folder, 'assessment.json'), 10_000_000)
    validate(report)
    if report['scope']['truncated']:
        reasons.append('The role source scan was truncated.')
    if any(item['status'] != 'completed' for item in report.get('scanner_runs', [])):
        reasons.append('A requested scanner is unavailable or incomplete.')
    observations = _read_json(_contained(folder, 'observations.json'), 10_000_000)
    if manifest.get('analysis_incomplete') or any(item['status'] == 'not_checked' for item in observations):
        reasons.append('Static role analysis was incomplete.')
    original = _read_json(_contained(folder, 'inventory.json'), 10_000_000)
    if original.get('fingerprint') != manifest.get('input_fingerprint'):
        raise ValueError('Session input fingerprint is inconsistent.')
    if original['coverage']['truncated']:
        reasons.append('Source discovery was truncated.')
    if any(item['reason'] != 'sensitive file not read' for item in original['coverage']['skipped']):
        reasons.append('Source discovery skipped unreadable or linked inputs.')
    selected_evidence = Path(evidence).absolute() if evidence else folder / 'evidence.json'
    if not selected_evidence.exists():
        return {'mode': mode, 'run_id': manifest['run_id'], 'complete': False,
                'reasons': reasons + ['Host evidence has not been provided.']}
    supplied = _read_json(selected_evidence)
    if not isinstance(supplied, dict) or supplied.get('agent_evidence_version') != 1:
        raise ValueError('Unsupported agent evidence format.')
    if any(supplied.get(key) != manifest.get(key) for key in ('run_id', 'mode', 'input_fingerprint')):
        raise ValueError('Evidence belongs to a different role or session.')
    current, _ = discover(root)
    if supplied.get('project_fingerprint') != current['fingerprint']:
        reasons.append('Project evidence is stale; rediscover and review current files.')
    if current['coverage']['truncated'] or any(item['reason'] != 'sensitive file not read' for item in current['coverage']['skipped']):
        reasons.append('Current project discovery is incomplete.')
    artifacts_root = _contained(folder, 'artifacts')
    artifacts = supplied.get('artifacts')
    if not isinstance(artifacts, list) or len(artifacts) != len(profile['artifacts']):
        reasons.append('Every required artifact needs reviewed evidence.')
        artifacts = []
    names = []
    for item in artifacts:
        if not isinstance(item, dict) or item.get('path') not in profile['artifacts']:
            raise ValueError('Evidence names an unknown role artifact.')
        names.append(item['path'])
        raw = read_regular(_contained(artifacts_root, item['path']))
        if item.get('status') != 'reviewed' or item.get('sha256') != digest(raw):
            reasons.append('An artifact is unreviewed or its hash is stale.')
        if item['path'].endswith('.json'):
            value = _read_json(_contained(artifacts_root, item['path']))
            if not isinstance(value, dict) or value.get('status') != 'reviewed':
                reasons.append('A structured artifact is still a draft.')
        elif re.search(r'Status:\s*draft', raw.decode('utf-8'), re.IGNORECASE):
            reasons.append('A text or stylesheet artifact is still a draft.')
    if set(names) != set(profile['artifacts']) or len(names) != len(set(names)):
        reasons.append('The artifact set is incomplete or duplicated.')
    checks = supplied.get('verifications')
    if not isinstance(checks, list) or len(checks) != len(profile['verifications']):
        reasons.append('Required role verifications are missing.')
        checks = []
    check_ids = []
    failed_check = False
    for item in checks:
        if not isinstance(item, dict) or item.get('id') not in profile['verifications']:
            raise ValueError('Unknown role verification.')
        check_ids.append(item['id'])
        result = item.get('result')
        if result == 'not_applicable':
            if not isinstance(item.get('justification'), str) or not item['justification'].strip():
                reasons.append('Not-applicable verifications need a scope-specific justification.')
            continue
        if result not in {'pass', 'fail'}:
            reasons.append('A required verification was not performed.')
            continue
        if any(not isinstance(item.get(key), str) or not item[key].strip() for key in ('method', 'expected', 'actual')):
            reasons.append('Verification method and expected/actual results are required.')
        if not _references(item.get('references'), root, artifacts_root):
            reasons.append('Verification references are absent, invalid or stale.')
        if result == 'fail':
            failed_check = True
            if expected_kind == 'implementation':
                reasons.append('Implementation verification has failed.')
    if set(check_ids) != set(profile['verifications']) or len(set(check_ids)) != len(check_ids):
        reasons.append('The verification set is incomplete or duplicated.')
    remaining = supplied.get('remaining_work')
    if not isinstance(remaining, list) or any(not isinstance(x, str) or not x.strip() for x in remaining):
        raise ValueError('Remaining work must be a list of explicit open items.')
    if failed_check and not remaining:
        reasons.append('Failed assessment checks must remain visible as open work.')
    before = {p: i['sha256'] for p, i in original['files'].items()}
    after = {p: i['sha256'] for p, i in current['files'].items()}
    changed = {p for p in set(before) | set(after) if before.get(p) != after.get(p)}
    if expected_kind == 'assessment':
        if current['fingerprint'] != original['fingerprint']:
            reasons.append('Application files changed during an assessment-only session.')
    else:
        implementation = supplied.get('implementation', {})
        if not isinstance(implementation, dict):
            raise ValueError('Invalid implementation disposition.')
        status = implementation.get('status')
        if status not in {'changed', 'no_change_needed', 'not_applicable'} or not isinstance(implementation.get('reason'), str) or not implementation['reason'].strip():
            reasons.append('Implementation disposition and justification are required.')
        changes = implementation.get('changes')
        if not isinstance(changes, list):
            raise ValueError('Implementation changes must be a list.')
        listed = set()
        for item in changes:
            if not isinstance(item, dict):
                raise ValueError('Invalid implementation change record.')
            path = item.get('path')
            _contained(root, path)
            if path in listed or item.get('before_sha256') != before.get(path) or item.get('after_sha256') != after.get(path):
                reasons.append('Change records are duplicated or do not match actual source hashes.')
            listed.add(path)
        if listed != changed or (status == 'changed' and not changed) or (status != 'changed' and changed):
            reasons.append('Actual source changes do not match the implementation disposition.')
        if not changed and current['fingerprint'] != original['fingerprint']:
            reasons.append('Untracked asset changes need a new scoped baseline.')
    if mode == 'VI' and expected_kind == 'implementation':
        dispositions = supplied.get('finding_dispositions')
        if not isinstance(dispositions, list):
            raise ValueError('VI requires finding dispositions.')
        identifiers = []
        for item in dispositions:
            if not isinstance(item, dict) or item.get('id') not in manifest['finding_ids']:
                raise ValueError('Unknown VI finding disposition.')
            identifiers.append(item['id'])
            if item.get('status') not in {'fixed', 'not_reproduced'} or not isinstance(item.get('evidence'), str) or not item['evidence'].strip():
                reasons.append('VI findings remain deferred or unverified.')
        if set(identifiers) != set(manifest['finding_ids']) or len(identifiers) != len(set(identifiers)):
            reasons.append('Every VI finding needs exactly one verified disposition.')
    return {'mode': mode, 'run_id': manifest['run_id'], 'complete': not reasons,
            'reasons': list(dict.fromkeys(reasons)), 'remaining_work': remaining,
            'note': 'Validates supplied evidence and file consistency; not independent proof of quality, safety or compliance.'}
