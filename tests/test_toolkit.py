import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vpad.catalog import ALIASES, brief, controls, mode_name, modes
from vpad.cli import _write_private, initialize, main
from vpad.report import gate, markdown
from vpad.scanner import MAX_FILE, scan


class CatalogTests(unittest.TestCase):
    def test_ids_and_domains_are_consistent(self):
        items = controls()
        self.assertEqual(len({c['id'] for c in items}), len(items))
        self.assertEqual(len(items), 110)
        domains = {c['domain'] for c in items}
        for spec in modes().values():
            self.assertTrue(set(spec['domains']) <= domains)

    def test_all_briefs_and_aliases(self):
        for mode in modes():
            for style in ['apple', 'google', 'preserve']:
                result = brief(mode, style)
                self.assertIn('VAAPAD execution protocol', result)
                self.assertIn('Deliverables', result)
                self.assertIn('not_checked', result)
        for alias, expected in ALIASES.items():
            self.assertEqual(mode_name(alias.lower()), expected)


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding='utf-8')
        return path

    def invoke(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()


class ScannerTests(WorkspaceTest):
    def test_every_rule_detects_a_representative_lead(self):
        samples = {
            'SECRET-PRIVATE-KEY': '-----BEGIN ' + 'PRIVATE KEY-----',
            'SECRET-PROVIDER': 'gh' + 'p_' + 'EXAMPLEONLY012345678901234567890123456789',
            'PUBLIC-SECRET': 'NEXT_' + 'PUBLIC_SERVICE_ROLE_KEY',
            'BROWSER-TOKEN': 'localStorage.' + 'setItem("token", value)',
            'DEBUG-FLAG': 'DEBUG' + '=True',
            'CORS-WILDCARD': 'origin' + ': "*"',
            'RAW-HTML': 'element.' + 'innerHTML = value',
            'SECRET-LOG': 'console.' + 'log(password)',
            'TLS-VERIFY-OFF': 'rejectUnauthorized' + ': false',
            'RLS-DISABLED': 'DISABLE ROW' + ' LEVEL SECURITY',
            'DIRECTORY-INDEX': 'autoindex' + ' on',
            'FOCUS-REMOVED': 'outline' + ': none;',
            'SQL-INTERPOLATION': 'SELECT * FROM users WHERE id = ' + '${userId}',
        }
        for expected, source in samples.items():
            with self.subTest(rule=expected):
                self.write('fixture.js', source)
                found = {f['rule'] for f in scan(self.root)['findings']}
                self.assertIn(expected, found)

    def test_secret_detection_never_copies_secret_to_report(self):
        secret = 'sk_' + 'live_' + 'EXAMPLEONLY01234567890123456789'
        self.write('server.js', 'const key = "' + secret + '";')
        report = scan(self.root)
        self.assertTrue(any(f['rule'] == 'SECRET-PROVIDER' for f in report['findings']))
        self.assertNotIn(secret, json.dumps(report))
        self.assertNotIn(secret, markdown(report))
        self.assertEqual(report['findings'][0]['status'], 'suspected')

    def test_authorization_not_inferred_from_clean_file(self):
        self.write('index.js', 'export const ok = true;')
        report = scan(self.root)
        self.assertFalse(report['findings'])
        self.assertTrue(all(c['status'] == 'not_checked' for c in report['controls']))
        self.assertTrue(gate(report))

    def test_debug_rls_cors_and_focus_leads(self):
        self.write('app.py', 'DEBUG' + ' = True\n')
        self.write('migration.sql', 'ALTER TABLE users DISABLE ROW LEVEL SECURITY;')
        self.write('server.js', 'cors({ origin: ' + '"*" });')
        self.write('style.css', 'button:focus { outline:' + ' none; }')
        report = scan(self.root)
        self.assertEqual({f['rule'] for f in report['findings']},
                         {'DEBUG-FLAG', 'RLS-DISABLED', 'CORS-WILDCARD', 'FOCUS-REMOVED'})

    def test_public_database_key_is_not_secret_by_name(self):
        self.write('client.ts', 'const key = import.meta.env.VITE_SUPABASE_ANON_KEY;')
        self.assertFalse(scan(self.root)['findings'])

    def test_sensitive_environment_is_not_read(self):
        value = 'do-not-output-this-value'
        self.write('.env', 'PASSWORD=' + value)
        report = scan(self.root)
        self.assertEqual(report['scope']['files_scanned'], 0)
        self.assertNotIn(value, json.dumps(report))
        self.assertEqual(report['findings'][0]['rule'], 'ENV-PRESENT')
        self.assertEqual(report['findings'][0]['severity'], 'medium')

    @unittest.skipIf(os.name == 'nt', 'Windows symlink privileges vary by runner')
    def test_symlink_files_and_directories_not_followed(self):
        outside = self.root / 'outside'
        outside.mkdir()
        (outside / 'secret.py').write_text('DEBUG' + '=True')
        inside = self.root / 'inside'
        inside.mkdir()
        (inside / 'linked.py').symlink_to(outside / 'secret.py')
        (inside / 'linked-dir').symlink_to(outside, target_is_directory=True)
        report = scan(inside)
        self.assertFalse(report['findings'])
        self.assertEqual(report['scope']['files_scanned'], 0)

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'FIFO requires Unix')
    def test_named_pipe_is_skipped(self):
        os.mkfifo(self.root / 'pipe.py')
        report = scan(self.root)
        self.assertEqual(report['scope']['skipped'][0]['reason'], 'not a regular file')

    def test_binary_oversized_and_generated_files_skipped(self):
        self.write('large.ts', 'a' * (MAX_FILE + 1))
        self.write('node_modules/vendor.js', 'DEBUG' + '=true')
        (self.root / 'binary.py').write_bytes(b'\x00\xff\x00')
        report = scan(self.root)
        self.assertFalse(report['findings'])
        self.assertEqual(report['scope']['files_scanned'], 0)
        self.assertEqual(len(report['scope']['skipped']), 2)

    def test_file_and_finding_budgets(self):
        self.write('app.py', ('DEBUG' + '=True\n') * 20)
        with patch('vpad.scanner.MAX_FINDINGS', 3):
            report = scan(self.root)
        self.assertEqual(len(report['findings']), 3)
        self.assertTrue(report['scope']['truncated'])
        self.assertTrue(gate(report, strict=False))
        with patch('vpad.scanner.MAX_FILES', 0):
            self.assertTrue(scan(self.root)['scope']['truncated'])

    def test_total_byte_budget_is_enforced(self):
        self.write('a.py', 'a' * 6)
        self.write('b.py', 'b' * 6)
        with patch('vpad.scanner.MAX_TOTAL', 10):
            report = scan(self.root)
        self.assertLessEqual(report['scope']['bytes_read'], 10)
        self.assertEqual(report['scope']['skipped'][0]['reason'], 'read budget limit')

    def test_domain_filter_and_unknown_domain(self):
        self.write('app.py', 'DEBUG' + '=True')
        report = scan(self.root, ['ux'])
        self.assertFalse(report['findings'])
        self.assertFalse(next(c for c in report['controls'] if c['id'] == 'SECURITY-01')['in_scope'])
        with self.assertRaises(ValueError):
            scan(self.root, ['invented'])


class GateTests(WorkspaceTest):
    def reviewed(self):
        report = scan(self.root)
        for c in report['controls']:
            c['status'] = 'not_applicable'
            c['justification'] = 'Synthetic empty test project, no application surface.'
        return report

    def test_gate_blocks_unknown_and_triage_is_explicit(self):
        report = scan(self.root)
        self.assertTrue(gate(report))
        self.assertFalse(gate(report, strict=False))

    def test_justified_not_applicable(self):
        self.assertFalse(gate(self.reviewed()))
        report = self.reviewed()
        report['controls'][0]['justification'] = ''
        with self.assertRaises(ValueError):
            gate(report)

    def test_rejects_incomplete_duplicate_and_bad_status_reports(self):
        for change in ['missing', 'duplicate', 'status', 'evidence']:
            report = self.reviewed()
            if change == 'missing':
                report['controls'].pop()
            elif change == 'duplicate':
                report['controls'][0] = report['controls'][1]
            elif change == 'status':
                report['controls'][0]['status'] = 'safe'
            else:
                report['controls'][0]['status'] = 'fixed'
            with self.subTest(change=change), self.assertRaises(ValueError):
                gate(report)

    def test_verified_requires_evidence_and_tests(self):
        report = self.reviewed()
        control = report['controls'][0]
        control.update(status='verified', evidence='Recorded test fixture verification',
                       tests=[{'command': 'synthetic', 'expected': 'pass', 'actual': 'pass', 'result': 'pass'}])
        self.assertFalse(gate(report))
        control['tests'] = []
        with self.assertRaises(ValueError):
            gate(report)

    def test_verified_rejects_failed_unexecuted_and_unstructured_tests(self):
        for test in ['claimed pass', {'result': 'pass'},
                     {'command': 'check', 'expected': 'pass', 'actual': 'failed', 'result': 'fail'},
                     {'command': 'check', 'expected': 'pass', 'actual': 'not run', 'result': 'not_run'}]:
            report = self.reviewed()
            report['controls'][0].update(status='verified', evidence='fixture', tests=[test])
            with self.subTest(test=test), self.assertRaises(ValueError):
                gate(report)

    def test_gate_rejects_bad_finding_severity_reference_and_duplicate_id(self):
        self.write('app.py', 'DEBUG' + '=True')
        for change in ['severity', 'control', 'duplicate']:
            report = scan(self.root)
            if change == 'duplicate':
                report['findings'].append(dict(report['findings'][0]))
            else:
                report['findings'][0][change] = 'invented'
            with self.subTest(change=change), self.assertRaises(ValueError):
                gate(report)

    def test_resolving_findings_requires_verification(self):
        self.write('app.py', 'DEBUG' + '=True')
        report = scan(self.root)
        self.assertTrue(gate(report, strict=False))
        f = report['findings'][0]
        f['status'] = 'fixed'
        with self.assertRaises(ValueError):
            gate(report, strict=False)
        f.update(evidence='Validated fixture only', tests=[{'command': 'synthetic', 'expected': 'pass', 'actual': 'pass', 'result': 'pass'}])
        self.assertFalse(gate(report, strict=False))


class CliTests(WorkspaceTest):
    def test_windows_redirected_output_uses_utf8(self):
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding='cp1252')
        with patch('vpad.cli.sys.platform', 'win32'), patch('vpad.cli.sys.stdout', stream):
            self.assertEqual(main(['list']), 0)
        stream.flush()
        self.assertIn('→', raw.getvalue().decode('utf-8'))
        stream.detach()

    def test_init_preserves_application_and_never_overwrites(self):
        original = self.write('AGENTS.md', 'User instructions')
        target = initialize(self.root)
        self.assertEqual(original.read_text(), 'User instructions')
        self.assertEqual(len(list((target / 'modes').glob('*.md'))), len(modes()))
        self.assertEqual((target / '.gitignore').read_text(), '*\n')
        with self.assertRaises(ValueError):
            initialize(self.root)
        if os.name == 'posix':
            self.assertEqual(target.stat().st_mode & 0o777, 0o700)
            self.assertEqual((target / 'INSTRUCTIONS.md').stat().st_mode & 0o777, 0o600)

    @unittest.skipIf(os.name == 'nt', 'Windows symlink privileges vary by runner')
    def test_init_rejects_existing_symlink(self):
        (self.root / '.vpad').symlink_to(self.root / 'nonexistent')
        with self.assertRaises(ValueError):
            initialize(self.root)

    @unittest.skipIf(os.name == 'nt', 'Windows symlink privileges vary by runner')
    def test_private_output_does_not_overwrite_or_follow_file_symlink(self):
        destination = self.write('existing.md', 'keep me')
        link = self.root / 'link.md'
        link.symlink_to(destination)
        for path in [destination, link]:
            with self.assertRaises(FileExistsError):
                _write_private(path, 'new content')
        self.assertEqual(destination.read_text(), 'keep me')

    def test_cli_aliases_and_errors(self):
        self.assertEqual(self.invoke(['UI', 'UX', '--style', 'apple'])[0], 0)
        self.assertIn('Apple', self.invoke(['UI', 'UX', '--style', 'apple'])[1])
        self.assertEqual(self.invoke(['FIBE'])[0], 0)
        self.assertEqual(self.invoke(['DOESNOTEXIST'])[0], 2)
        self.assertEqual(self.invoke(['scan', str(self.root / 'missing')])[0], 2)

    def test_json_output_exit_codes_and_gate(self):
        self.write('app.py', 'DEBUG' + '=True')
        target = self.root / 'assessment.json'
        code, _, _ = self.invoke(['scan', str(self.root), '--format', 'json', '--output', str(target)])
        self.assertEqual(code, 1)
        self.assertEqual(self.invoke(['gate', str(target)])[0], 1)
        self.assertEqual(self.invoke(['scan', str(self.root), '--output', str(target)])[0], 2)
        self.assertEqual(self.invoke(['scan', str(self.root), '--fail-on', 'critical'])[0], 0)

    def test_invalid_report_does_not_echo_contents_or_traceback(self):
        path = self.write('bad.json', '{secret-content')
        code, out, err = self.invoke(['gate', str(path)])
        self.assertEqual(code, 2)
        self.assertNotIn('secret-content', out + err)
        self.assertNotIn('Traceback', out + err)


if __name__ == '__main__':
    unittest.main()
