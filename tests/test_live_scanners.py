"""Opt-in tests against real executables and synthetic inputs; no production targets."""

import json
import os
import random
import shutil
import string
import subprocess
import tempfile
import unittest
from pathlib import Path

from vpad.integrations import RULES, audit


ENABLED = os.environ.get('VPAD_LIVE_SCANNERS') == '1'


@unittest.skipUnless(ENABLED, 'Set VPAD_LIVE_SCANNERS=1 with installed scanners')
class LiveScannerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def require(self, tool):
        self.assertIsNotNone(shutil.which(tool), f'Live tests requested but {tool} is not installed')

    def git(self, *args):
        result = subprocess.run(['git', '-C', str(self.root), *args], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 0, 'Synthetic Git fixture command failed')
        return result.stdout

    def test_semgrep_every_bundled_rule_and_safe_control(self):
        self.require('semgrep')
        # Files live under tests/ deliberately, to check that implicit exclusions are disabled.
        target = self.root / 'tests'
        target.mkdir()
        (target / 'unsafe.py').write_text('''import os, subprocess, pickle, requests
value = input()
subprocess.run(value, shell=True)
eval(value)
pickle.loads(value)
database.execute(f"SELECT * FROM rows WHERE id = {value}")
requests.get("https://example.invalid", verify=False)
''')
        (target / 'unsafe.ts').write_text('''import * as child_process from "child_process";
eval(request.body.code);
element.innerHTML = request.body.html;
child_process.exec(request.body.command);
''')
        # Target settings and comments must not suppress findings.
        (self.root / '.semgrepignore').write_text('*\n')
        (self.root / '.gitignore').write_text('*\n')
        report = audit(self.root, ['code'])
        self.assertEqual(report['scanner_runs'][0]['status'], 'completed')
        findings = [f for f in report['findings'] if f.get('scanner') == 'semgrep']
        self.assertEqual({f['rule'] for f in findings}, set(RULES))
        self.assertNotIn('request.body.command', json.dumps(findings))

    def test_semgrep_clean_code_has_no_ast_findings_and_no_verified_controls(self):
        self.require('semgrep')
        (self.root / 'safe.py').write_text('def double(value):\n    return value * 2\n# eval(user) in a comment\n')
        report = audit(self.root, ['code'])
        self.assertEqual(report['scanner_runs'][0]['status'], 'completed')
        self.assertEqual([f for f in report['findings'] if f.get('scanner') == 'semgrep'], [])
        self.assertFalse(any(c['status'] == 'verified' for c in report['controls']))

    def test_gitleaks_detects_deleted_secret_on_local_tag_without_leaking_value(self):
        self.require('gitleaks')
        self.git('init', '-q')
        self.git('config', 'user.name', 'VAAPAD synthetic tests')
        self.git('config', 'user.email', 'fixture@example.invalid')
        (self.root / 'README.md').write_text('synthetic repository')
        self.git('add', '.')
        self.git('commit', '-qm', 'initial fixture')
        initial = self.git('rev-parse', 'HEAD').decode().strip()
        fake = 'gh' + 'p_' + ''.join(random.Random(275).choices(string.ascii_letters + string.digits, k=36))
        (self.root / 'credentials.txt').write_text('github_token = "' + fake + '"\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'synthetic test credential only')
        self.git('tag', 'synthetic-history-only')
        self.git('reset', '--hard', initial)
        # Ignore configuration inside the target repository must not suppress history.
        (self.root / '.gitleaks.toml').write_text('[[allowlists]]\npaths = [".*"]\n')
        (self.root / '.gitleaksignore').write_text('*')
        report = audit(self.root, ['secrets'])
        self.assertEqual(report['scanner_runs'][0]['status'], 'completed')
        findings = [f for f in report['findings'] if f.get('scanner') == 'gitleaks']
        self.assertTrue(findings, 'Expected a secret on a locally reachable tag')
        self.assertTrue(any(f['path'] == 'credentials.txt' for f in findings))
        self.assertNotIn(fake, json.dumps(report))

    def test_git_scope_rejects_nested_directory_and_reports_shallow_clone(self):
        self.require('gitleaks')
        self.git('init', '-q')
        self.git('config', 'user.name', 'VAAPAD synthetic tests')
        self.git('config', 'user.email', 'fixture@example.invalid')
        (self.root / 'app.py').write_text('pass')
        self.git('add', '.')
        self.git('commit', '-qm', 'initial fixture')
        nested = self.root / 'nested'
        nested.mkdir()
        report = audit(nested, ['secrets'])
        self.assertEqual(report['scanner_runs'][0]['status'], 'invalid_repository')
        shallow = self.root / 'clone'
        result = subprocess.run(['git', 'clone', '-q', '--depth=1', self.root.as_uri(), str(shallow)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 0, 'Shallow synthetic fixture clone failed')
        report = audit(shallow, ['secrets'])
        self.assertEqual(report['scanner_runs'][0]['status'], 'partial')
        self.assertTrue(report['scanner_runs'][0]['coverage']['shallow'])

    def test_osv_live_dependency_advisories_without_installing_packages(self):
        self.require('osv-scanner')
        if os.environ.get('VPAD_LIVE_NETWORK') != '1':
            self.skipTest('Set VPAD_LIVE_NETWORK=1 to allow synthetic dependency metadata queries')
        lock = {'name': 'vpad-synthetic', 'version': '1.0.0', 'lockfileVersion': 3,
                'packages': {'': {'name': 'vpad-synthetic', 'version': '1.0.0', 'dependencies': {'lodash': '4.17.20'}},
                             'node_modules/lodash': {'version': '4.17.20'}}}
        (self.root / 'package-lock.json').write_text(json.dumps(lock))
        report = audit(self.root, ['dependencies'], allow_network=True)
        self.assertEqual(report['scanner_runs'][0]['status'], 'completed')
        findings = [f for f in report['findings'] if f.get('scanner') == 'osv-scanner']
        self.assertTrue(any(f['package'] == 'lodash' for f in findings))
        self.assertTrue(any(f['advisory'] == 'GHSA-35jh-r3h4-6jhm' for f in findings))
        self.assertFalse((self.root / 'node_modules').exists())


if __name__ == '__main__':
    unittest.main()
