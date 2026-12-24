"""Contract, failure, isolation and subprocess tests without external scanner dependencies."""

import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from vpad.cli import main
from vpad.integrations import RULES, _adapter, _executable, audit, parse_gitleaks, parse_osv, parse_semgrep
from vpad.process import Execution, environment, run
from vpad.report import gate, markdown, validate
from vpad.scanner import _commit
from vpad.snapshot import snapshot


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.root = self.base / 'project'
        self.work = self.base / 'workspace'
        self.root.mkdir()
        self.work.mkdir()

    def write(self, name, text):
        target = self.root / name
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_text(text, encoding='utf-8')
        return target


class ProcessTests(Fixture):
    def test_success_failure_and_stderr_are_not_echoed(self):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            result = run([sys.executable, '-c', 'import sys; print("json"); print("secret",file=sys.stderr); sys.exit(10)'],
                         self.work, environment(self.work), timeout=5)
        self.assertEqual(result.status, 'completed')
        self.assertEqual(result.code, 10)
        self.assertEqual(result.output.strip(), b'json')
        self.assertNotIn('secret', out.getvalue() + err.getvalue() + repr(result))

    def test_timeout_and_output_limit(self):
        result = run([sys.executable, '-c', 'import time; time.sleep(10)'], self.work, environment(self.work), timeout=0.1)
        self.assertEqual(result.status, 'timeout')
        self.assertEqual(result.output, b'')
        result = run([sys.executable, '-c', 'print("x"*100000)'], self.work, environment(self.work), timeout=5, max_output=128)
        self.assertEqual(result.status, 'output_limit')
        self.assertEqual(result.output, b'')

    def test_environment_drops_credentials_and_tool_configuration(self):
        with patch.dict(os.environ, {'GITLEAKS_CONFIG': '/untrusted', 'SEMGREP_APP_TOKEN': 'secret',
                                    'GIT_CONFIG_COUNT': '100', 'PYTHONPATH': '/untrusted', 'HTTPS_PROXY': 'https://proxy'}):
            env = environment(self.work)
            for key in ['GITLEAKS_CONFIG', 'SEMGREP_APP_TOKEN', 'PYTHONPATH', 'HTTPS_PROXY']:
                self.assertNotIn(key, env)
            self.assertEqual(env['GIT_CONFIG_COUNT'], '2')
            self.assertEqual(env['HOME'], str(self.work))
            self.assertEqual(env['SEMGREP_SEND_METRICS'], 'off')
            self.assertEqual(environment(self.work, True)['HTTPS_PROXY'], 'https://proxy')

    def test_missing_executable_and_invalid_budgets(self):
        self.assertEqual(run([str(self.work / 'missing')], self.work, {}, 1).status, 'error')
        for timeout in [0, -1, 601]:
            with self.assertRaises(ValueError):
                run([sys.executable], self.work, {}, timeout)

    def test_child_path_and_commit_probe_cannot_execute_project_tools(self):
        with patch.dict(os.environ, {'PATH': os.pathsep.join([str(self.root), '.', str(Path(sys.executable).parent)])}):
            env = environment(self.work, project=self.root)
            self.assertNotIn(str(self.root), env['PATH'].split(os.pathsep))
            self.assertNotIn('.', env['PATH'].split(os.pathsep))
        with patch('vpad.scanner.shutil.which', return_value=str(self.root / 'git')), \
             patch('vpad.scanner.subprocess.run') as runner:
            self.assertIsNone(_commit(self.root))
            runner.assert_not_called()

    @unittest.skipUnless(os.name == 'posix', 'POSIX process groups')
    def test_timeout_terminates_inherited_child_processes(self):
        marker = self.work / 'escaped.txt'
        child = f'import time; from pathlib import Path; time.sleep(1); Path({str(marker)!r}).write_text("bad")'
        parent = f'import subprocess,sys,time; subprocess.Popen([sys.executable,"-c",{child!r}]); time.sleep(10)'
        result = run([sys.executable, '-c', parent], self.work, environment(self.work), timeout=0.3)
        self.assertEqual(result.status, 'timeout')
        time.sleep(1.1)
        self.assertFalse(marker.exists())


class SnapshotTests(Fixture):
    def test_snapshot_ignores_target_scanner_config_and_generated_files(self):
        self.write('src/server.py', 'print("ok")')
        self.write('.semgrepignore', '*')
        self.write('.semgrep.yml', 'untrusted config')
        self.write('osv-scanner.toml', 'untrusted config')
        self.write('node_modules/x.js', 'eval(unknown)')
        self.write('.env', 'secret')
        selected, coverage = snapshot(self.root, self.work, 'code')
        self.assertEqual(selected, ['src/server.py'])
        self.assertEqual(coverage['files'], 1)
        self.assertFalse((self.work / '.semgrepignore').exists())
        if os.name == 'posix':
            self.assertEqual((self.work / selected[0]).stat().st_mode & 0o777, 0o600)

    def test_lockfile_selection_and_limits(self):
        self.write('nested/package-lock.json', '{}')
        self.write('app.py', 'print("ok")')
        selected, coverage = snapshot(self.root, self.work, 'dependencies')
        self.assertEqual(selected, ['nested/package-lock.json'])
        self.assertEqual(coverage['bytes'], 2)
        with patch('vpad.snapshot.MAX_FILES', 0):
            _, coverage = snapshot(self.root, self.base / 'other', 'code')
        self.assertTrue(coverage['truncated'])

    @unittest.skipIf(os.name == 'nt', 'Windows symlink privileges vary')
    def test_no_symlink_reads_and_executable_from_project_rejected(self):
        outside = self.base / 'outside.py'
        outside.write_text('secret')
        (self.root / 'link.py').symlink_to(outside)
        selected, coverage = snapshot(self.root, self.work, 'code')
        self.assertEqual(selected, [])
        self.assertEqual(coverage['skipped'], 1)
        with patch('vpad.integrations.shutil.which', return_value=str(self.root / 'semgrep')):
            self.assertIsNone(_executable('semgrep', self.root))


class ParserTests(Fixture):
    def test_gitleaks_drops_every_secret_and_personal_field(self):
        item = {'RuleID': 'github-pat', 'Commit': 'a' * 40, 'File': 'old/credentials.txt', 'StartLine': 4,
                'Secret': 'SECRET_SENTINEL', 'Match': 'SECRET_SENTINEL', 'Message': 'SECRET_SENTINEL',
                'Author': 'PRIVATE_AUTHOR', 'Email': 'PRIVATE_EMAIL', 'Description': 'SECRET_SENTINEL'}
        results = parse_gitleaks([item], self.root)
        serialized = json.dumps(results)
        for sentinel in ['SECRET_SENTINEL', 'PRIVATE_AUTHOR', 'PRIVATE_EMAIL']:
            self.assertNotIn(sentinel, serialized)
        self.assertEqual(results[0]['commit'], 'a' * 40)
        self.assertEqual(results[0]['control'], 'SECURITY-21')
        self.assertEqual(results, parse_gitleaks([item], self.root))

    def test_paths_outside_scope_are_rejected(self):
        for path in ['../secret.py', '/outside/secret.py', 'bad\nname.py']:
            with self.subTest(path=path), self.assertRaises(ValueError):
                parse_gitleaks([{'RuleID': 'test', 'Commit': 'a' * 40, 'File': path, 'StartLine': 1}], self.root)

    def test_semgrep_uses_trusted_messages_and_requires_coverage(self):
        data = {'results': [{'check_id': 'vpad.python-dynamic-evaluation', 'path': str(self.root / 'app.py'),
                             'start': {'line': 2}, 'extra': {'message': 'SECRET_SENTINEL', 'lines': 'SECRET_SENTINEL'}}],
                'errors': [], 'paths': {'scanned': [str(self.root / 'app.py')]}}
        results, partial, count = parse_semgrep(data, self.root, ['app.py'])
        self.assertFalse(partial)
        self.assertEqual(count, 1)
        self.assertNotIn('SECRET_SENTINEL', json.dumps(results))
        data['errors'] = [{'message': 'SECRET_SENTINEL'}]
        self.assertTrue(parse_semgrep(data, self.root, ['app.py'])[1])
        data['errors'] = []
        self.assertTrue(parse_semgrep(data, self.root, ['app.py', 'other.py'])[1])
        data['results'][0]['check_id'] = 'untrusted-rule'
        with self.assertRaises(KeyError):
            parse_semgrep(data, self.root, ['app.py'])

    def osv(self, severity=None):
        vuln = {'id': 'GHSA-test-1234-abcd', 'summary': 'SECRET_SENTINEL', 'details': 'SECRET_SENTINEL',
                'database_specific': {'severity': severity} if severity else {}}
        return {'results': [{'source': {'path': str(self.root / 'package-lock.json')}, 'packages': [
            {'package': {'name': 'example', 'version': '1.0.0', 'ecosystem': 'npm'}, 'vulnerabilities': [vuln]}]}]}

    def test_osv_normalizes_severity_without_copying_advisory_text(self):
        for label, expected in [('CRITICAL', 'critical'), ('MODERATE', 'medium'), (None, 'high')]:
            with self.subTest(label=label):
                results, partial, count = parse_osv(self.osv(label), self.root, ['package-lock.json'])
                self.assertEqual(results[0]['severity'], expected)
                self.assertFalse(partial)
                self.assertEqual(count, 1)
                self.assertNotIn('SECRET_SENTINEL', json.dumps(results))

    def test_osv_group_severity_withdrawn_and_missing_coverage(self):
        data = self.osv()
        package = data['results'][0]['packages'][0]
        package['groups'] = [{'ids': ['GHSA-test-1234-abcd'], 'max_severity': '9.8'}]
        self.assertEqual(parse_osv(data, self.root, ['package-lock.json'])[0][0]['severity'], 'critical')
        package['vulnerabilities'][0]['withdrawn'] = '2025-01-01'
        self.assertEqual(parse_osv(data, self.root, ['package-lock.json'])[0], [])
        self.assertTrue(parse_osv({'results': []}, self.root, ['package-lock.json'])[1])

    def test_osv_fixed_versions_match_the_affected_package(self):
        data = self.osv('HIGH')
        data['results'][0]['packages'][0]['vulnerabilities'][0]['affected'] = [
            {'package': {'name': 'example', 'ecosystem': 'npm'},
             'ranges': [{'events': [{'introduced': '0'}, {'fixed': '1.2.3'}]}]},
            {'package': {'name': 'other', 'ecosystem': 'npm'},
             'ranges': [{'events': [{'fixed': '9.9.9'}]}]}]
        findings, _, _ = parse_osv(data, self.root, ['package-lock.json'])
        self.assertEqual(findings[0]['fixed_versions'], ['1.2.3'])
        self.assertEqual(findings[0]['advisory_url'], 'https://osv.dev/GHSA-test-1234-abcd')
        original_id = findings[0]['id']
        data['results'][0]['packages'][0]['vulnerabilities'][0]['affected'][0]['ranges'][0]['events'].append({'fixed': '2.0.0'})
        self.assertEqual(parse_osv(data, self.root, ['package-lock.json'])[0][0]['id'], original_id)


class AdapterTests(Fixture):
    def code_result(self, errors=None):
        target = self.work / 'input' / 'app.py'
        return Execution('completed', 0, json.dumps({'results': [], 'errors': errors or [],
                                                    'paths': {'scanned': [str(target)]}}).encode())

    def test_network_is_explicit_and_missing_tools_not_passed(self):
        with patch('vpad.integrations._executable') as executable:
            record, _ = _adapter('dependencies', self.root, self.work, False, 60)
            self.assertEqual(record['status'], 'network_disabled')
            executable.assert_not_called()
        with patch('vpad.integrations._executable', return_value=None):
            record, _ = _adapter('code', self.root, self.work, False, 60)
            self.assertEqual(record['status'], 'missing_tool')

    def test_code_command_is_fixed_and_sanitized(self):
        self.write('app.py', 'print("ok")')
        with patch('vpad.integrations._executable', return_value='/trusted/semgrep'), \
             patch('vpad.integrations._version', return_value=('1.190.0', 'completed')), \
             patch('vpad.integrations.run', return_value=self.code_result()) as runner:
            record, findings = _adapter('code', self.root, self.work, False, 60)
        self.assertEqual(record['status'], 'completed')
        self.assertEqual(findings, [])
        argv = runner.call_args.args[0]
        for required in ['--metrics=off', '--disable-version-check', '--disable-nosem', '--oss-only', '--no-autofix']:
            self.assertIn(required, argv)
        self.assertNotIn('--config=auto', argv)
        self.assertNotIn('SEMGREP_APP_TOKEN', runner.call_args.args[2])

    def test_dependency_command_disables_build_and_resolution(self):
        self.write('package-lock.json', '{}')
        data = {'results': [{'source': {'path': str(self.work / 'input' / 'package-lock.json')}, 'packages': []}]}
        with patch('vpad.integrations._executable', return_value='/trusted/osv-scanner'), \
             patch('vpad.integrations._version', return_value=('2.8.1', 'completed')), \
             patch('vpad.integrations.run', return_value=Execution('completed', 0, json.dumps(data).encode())) as runner:
            record, _ = _adapter('dependencies', self.root, self.work, True, 60)
        self.assertEqual(record['status'], 'completed')
        argv = runner.call_args.args[0]
        for flag in ['--no-resolve', '--no-call-analysis=go', '--no-call-analysis=rust', '--all-packages']:
            self.assertIn(flag, argv)
        self.assertEqual(len([x for x in argv if x.startswith('--lockfile=:')]), 1)

    def test_git_options_redact_and_bypass_target_ignore_configuration(self):
        with patch('vpad.integrations._executable', return_value='/trusted/gitleaks'), \
             patch('vpad.integrations._version', return_value=('8.30.1', 'completed')), \
             patch('vpad.integrations._git_scope', return_value=False), \
             patch('vpad.integrations.run', return_value=Execution('completed', 0, b'[]')) as runner:
            record, _ = _adapter('secrets', self.root, self.work, False, 60)
        self.assertEqual(record['status'], 'completed')
        argv = runner.call_args.args[0]
        self.assertIn('--redact=100', argv)
        self.assertIn('--ignore-gitleaks-allow', argv)
        self.assertIn('--log-opts=--all --full-history --no-ext-diff --no-textconv HEAD', argv)
        self.assertNotEqual(argv[argv.index('--gitleaks-ignore-path') + 1], str(self.root))

    def test_same_location_matches_are_grouped_without_secret_based_ids(self):
        item = {'RuleID': 'github-pat', 'Commit': 'a' * 40, 'File': 'old.txt', 'StartLine': 1}
        payload = json.dumps([item, dict(item, Secret='DIFFERENT_SECRET')]).encode()
        with patch('vpad.integrations._executable', return_value='/trusted/gitleaks'), \
             patch('vpad.integrations._version', return_value=('8.30.1', 'completed')), \
             patch('vpad.integrations._git_scope', return_value=False), \
             patch('vpad.integrations.run', return_value=Execution('completed', 10, payload)):
            record, findings = _adapter('secrets', self.root, self.work, False, 60)
        self.assertEqual(record['status'], 'completed')
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['occurrences'], 2)
        self.assertNotIn('DIFFERENT_SECRET', json.dumps(findings))

    def test_failure_modes_preserve_incomplete_status(self):
        cases = [Execution('timeout'), Execution('output_limit'), Execution('error'),
                 Execution('completed', 0, b'invalid secret output'), Execution('completed', 7, b'{}')]
        for index, result in enumerate(cases):
            work = self.base / f'work{index}'
            work.mkdir()
            self.write('app.py', 'pass')
            with self.subTest(status=result.status, code=result.code), \
                 patch('vpad.integrations._executable', return_value='/trusted/semgrep'), \
                 patch('vpad.integrations._version', return_value=('1.190.0', 'completed')), \
                 patch('vpad.integrations.run', return_value=result):
                record, findings = _adapter('code', self.root, work, False, 60)
            self.assertNotEqual(record['status'], 'completed')
            self.assertEqual(findings, [])
            self.assertNotIn('secret output', json.dumps(record))

    def test_shallow_history_and_semgrep_errors_are_partial(self):
        with patch('vpad.integrations._executable', return_value='/trusted/gitleaks'), \
             patch('vpad.integrations._version', return_value=('8.30.1', 'completed')), \
             patch('vpad.integrations._git_scope', return_value=True), \
             patch('vpad.integrations.run', return_value=Execution('completed', 0, b'[]')):
            self.assertEqual(_adapter('secrets', self.root, self.work, False, 60)[0]['status'], 'partial')

    def test_no_targets_is_open(self):
        with patch('vpad.integrations._executable', return_value='/trusted/semgrep'), \
             patch('vpad.integrations._version', return_value=('1.190.0', 'completed')):
            self.assertEqual(_adapter('code', self.root, self.work, False, 60)[0]['status'], 'no_targets')


class AuditContractTests(Fixture):
    def test_failures_block_even_triage_and_render_in_markdown(self):
        with patch('vpad.integrations._executable', return_value=None):
            report = audit(self.root, ['code', 'secrets'])
        validate(report)
        self.assertTrue(gate(report, strict=False))
        self.assertIn('missing_tool', markdown(report))
        self.assertTrue(all(c['status'] == 'not_checked' for c in report['controls']))
        report['scanner_runs'].pop()
        with self.assertRaises(ValueError):
            gate(report, strict=False)

    def test_invalid_inputs_fail_before_scanning(self):
        for kwargs in [{'scanners': ['unknown']}, {'timeout': 0}, {'timeout': 601}]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                audit(self.root, **kwargs)

    def test_integrated_schema_cannot_be_silently_downgraded(self):
        with patch('vpad.integrations._executable', return_value=None):
            report = audit(self.root, ['code'])
        self.assertEqual(report['schema_version'], 2)
        report['schema_version'] = 1
        with self.assertRaises(ValueError):
            validate(report)

    def test_cli_writes_private_report_even_when_scanner_missing(self):
        destination = self.base / 'audit.json'
        with patch('vpad.integrations._executable', return_value=None), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = main(['audit', str(self.root), '--scanner', 'code', '--format', 'json', '--output', str(destination)])
        self.assertEqual(code, 2)
        self.assertTrue(destination.exists())
        report = json.loads(destination.read_text())
        self.assertEqual(report['scanner_runs'][0]['status'], 'missing_tool')

    def test_completed_coverage_cannot_hide_partial_fields(self):
        with patch('vpad.integrations._executable', return_value=None):
            report = audit(self.root, ['code'])
        report['scanner_runs'][0].update(status='completed', coverage={'truncated': True})
        with self.assertRaises(ValueError):
            validate(report)

    def test_markdown_escapes_untrusted_paths(self):
        with patch('vpad.integrations._executable', return_value=None):
            report = audit(self.root, ['code'])
        report['project'] = '<img src=x onerror=evil>[click](javascript:evil)`'
        rendered = markdown(report)
        self.assertNotIn('<img', rendered)
        self.assertIn('&lt;img', rendered)
        self.assertNotIn('[click]', rendered)
