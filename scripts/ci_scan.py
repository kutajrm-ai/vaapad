"""CI scanner policy. This is a known-pattern check, not the complete release gate."""

import argparse
import importlib.metadata
import re
import sys
import tempfile
from pathlib import Path

# This helper belongs to the toolkit's trusted CI; it does not load a target's scripts.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vpad.integrations import audit
from vpad.report import SEVERITY, validate


def evaluate(report, required):
    validate(report)
    runs = report.get('scanner_runs', [])
    if {r['name'] for r in runs} != set(required) or any(r['status'] != 'completed' for r in runs):
        return 2
    if report['scope']['truncated']:
        return 2
    # Regex leads include intentional fixture/pattern text. The CI policy explicitly
    # gates external tools; the complete evidence gate still includes all controls.
    if any(f.get('scanner') and f['status'] in {'suspected', 'confirmed', 'not_checked'}
           and SEVERITY[f['severity']] >= SEVERITY['high'] for f in report['findings']):
        return 1
    return 0


def inventory():
    packages = set()
    for distribution in importlib.metadata.distributions():
        name, version = distribution.metadata['Name'], distribution.version
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', name or '') or not re.fullmatch(r'[A-Za-z0-9_.+!-]+', version):
            raise ValueError('Cannot safely represent an installed package in the dependency inventory.')
        packages.add(f'{name}=={version}')
    if not packages:
        raise ValueError('The Python dependency inventory is empty.')
    return '\n'.join(sorted(packages)) + '\n'


def summarize(report):
    for item in report['scanner_runs']:
        print(f"{item['tool']} {item['version'] or 'unknown'}: {item['status']}; {item['findings']} leads")
    count = sum(not f.get('scanner') for f in report['findings'])
    print(f'{count} local regex leads retained for manual review; not part of this external-scanner CI threshold.')
    for finding in report['findings']:
        if finding.get('scanner') == 'osv-scanner':
            # No secret snippets or repository paths are printed to CI logs.
            print(f"Dependency advisory: {finding['advisory']} ({finding['severity']})")


def main(project):
    source = audit(project, ['code', 'secrets'], timeout=120)
    summarize(source)
    source_result = evaluate(source, ['code', 'secrets'])
    with tempfile.TemporaryDirectory(prefix='vpad-ci-inventory-') as directory:
        (Path(directory) / 'requirements.txt').write_text(inventory(), encoding='utf-8')
        dependencies = audit(directory, ['dependencies'], allow_network=True, timeout=120)
    summarize(dependencies)
    dependency_result = evaluate(dependencies, ['dependencies'])
    print('Dependency scope: installed Python environment (including scanner tooling); no native-tool dependency inventory.')
    print('CI checks do not replace the complete reviewed-evidence release gate.')
    return max(source_result, dependency_result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('project', nargs='?', default='.')
    args = parser.parse_args()
    raise SystemExit(main(args.project))
