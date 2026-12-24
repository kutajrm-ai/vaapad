"""Synthetic host evidence tests contracts, not an AI's judgment or a real app."""

import contextlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vpad.agents import context_from, prepare, profiles
from vpad.catalog import brief, modes
from vpad.cli import main
from vpad.completion import verify_run
from vpad.project import digest, discover
from vpad.integrations import audit
from vpad.scanner import scan
from vpad.webchecks import inspect_pages


CONTEXT = {'legal_entity': 'Example Test Ltd', 'contact': 'test@example.invalid',
           'operating_countries': ['GB'], 'customer_countries': ['GB'], 'data_categories': ['email'],
           'processors': [], 'payments': False}


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf-8')


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / 'app'
        self.root.mkdir()
        files = {'package.json': json.dumps({'dependencies': {'react': '1', 'express': '1'},
                                           'scripts': {'test': 'DO_NOT_EXECUTE_TARGET_SCRIPTS'}}),
                 'api/users.js': 'export const users = [];\n',
                 'db/schema.sql': 'ALTER TABLE users DISABLE ROW LEVEL SECURITY;\n',
                 'Dockerfile': 'FROM example.invalid/base\nCOPY . /app\n',
                 'tests/example.test.js': 'export const testFixture = true;\n',
                 'android/AndroidManifest.xml': '<manifest/>',
                 'index.html': '<html><body><img src="hero.png"><form><input type="password"></form>'
                               '<a href="missing.html">Missing</a></body></html>'}
        for name, content in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding='utf-8')
        (self.root / 'hero.png').write_bytes(b'fixture-only' * 25_000)
        self.context = Path(self.temp.name) / 'intake.json'
        save(self.context, CONTEXT)

    def run_role(self, mode, **kwargs):
        return prepare(mode, self.root, context=self.context, **kwargs)

    def host_evidence(self, folder, *, assessment_fail=False):
        """Simulate a host attestation on fixtures; no real-world quality assertion."""
        value = load(folder / 'evidence.example.json')
        for artifact in value['artifacts']:
            path = folder / 'artifacts' / artifact['path']
            if path.suffix == '.json':
                document = load(path)
                document['status'] = 'reviewed'
                save(path, document)
            else:
                path.write_text(path.read_text(encoding='utf-8').replace('Status: draft', 'Status: reviewed'), encoding='utf-8')
            artifact.update(status='reviewed', sha256=digest(path.read_bytes()))
        reference = {'scope': 'artifact', 'path': value['artifacts'][0]['path'],
                     'sha256': value['artifacts'][0]['sha256'], 'line': 1}
        for check in value['verifications']:
            check.update(result='fail' if assessment_fail else 'pass', method='Synthetic contract fixture',
                         expected='A bound evidence reference', actual='The fixture reference matches',
                         references=[reference])
        value['implementation'] = {'status': 'no_change_needed', 'reason': 'Synthetic evidence-validator fixture only.', 'changes': []}
        value['finding_dispositions'] = [{'id': key, 'status': 'not_reproduced', 'evidence': 'Synthetic validator fixture only.'}
                                         for key in load(folder / 'run.json')['finding_ids']]
        value['remaining_work'] = ['Synthetic failed assessment remains open.'] if assessment_fail else []
        save(folder / 'evidence.json', value)
        return value

    def test_profiles_match_all_sixteen_roles(self):
        self.assertEqual(set(profiles()), set(modes()) - {'ALL'})
        self.assertEqual(len(profiles()), 16)
        steps = [tuple(p['steps']) for p in profiles().values()]
        self.assertEqual(len(set(steps)), 16)
        for mode, profile in profiles().items():
            self.assertEqual(len(set(profile['verifications'])), len(profile['verifications']))
            self.assertIn(profile['steps'][0], brief(mode))

    def test_inventory_has_actual_stack_routes_database_deployment_tests(self):
        inventory, texts = discover(self.root)
        self.assertEqual(inventory['frameworks'], ['Express', 'React'])
        self.assertIn('Android', inventory['stacks'])
        self.assertEqual(inventory['route_files'], ['api/users.js'])
        self.assertEqual(inventory['database_files'], ['db/schema.sql'])
        self.assertEqual(inventory['deployment_files'], ['Dockerfile'])
        self.assertEqual(inventory['test_files'], ['tests/example.test.js'])
        self.assertNotIn('hero.png', texts)
        self.assertEqual(inventory['assets'][0]['sha256'], digest((self.root / 'hero.png').read_bytes()))

    def test_role_specific_artifacts(self):
        perf, _ = self.run_role('PERF')
        baseline = load(perf / 'artifacts/baseline.json')
        self.assertEqual(baseline['asset_sizes'][0]['bytes'], (self.root / 'hero.png').stat().st_size)
        self.assertEqual(baseline['runtime_metrics'], [])
        self.assertEqual(baseline['measurement_status'], 'not_checked')
        seo, _ = self.run_role('SEO')
        audit = load(seo / 'artifacts/route-audit.json')
        self.assertEqual(audit['route_candidates'], ['api/users.js'])
        self.assertIn('HTML-TITLE', {f['rule'] for f in audit['observations']})
        self.assertIn('HTML-BROKEN-LOCAL-LINK', {f['rule'] for f in audit['observations']})
        qa, _ = self.run_role('QA')
        self.assertEqual(load(qa / 'artifacts/test-matrix.json')['existing_tests'], ['tests/example.test.js'])
        db, _ = self.run_role('DB')
        self.assertIn('db/schema.sql', (db / 'artifacts/schema-review.md').read_text())
        devops, _ = self.run_role('DEVOPS')
        self.assertIn('DOCKER-USER', {f['rule'] for f in load(devops / 'observations.json')})
        mobile, _ = self.run_role('MOBILE')
        self.assertEqual(load(mobile / 'artifacts/device-test-matrix.json')['execution_status'], 'not_run')
        legal, _ = self.run_role('LEGAL')
        self.assertIsNone(load(legal / 'artifacts/rights-register.json')['assets'][0]['license'])

    def test_html_safe_and_unsafe_fixtures(self):
        unsafe = inspect_pages({'index.html': (self.root / 'index.html').read_text()}, [])
        rules = {f['rule'] for f in unsafe}
        self.assertTrue({'HTML-ALT', 'HTML-LABEL', 'HTML-LANG', 'HTML-PASSWORD-GET', 'HTML-TITLE',
                         'HTML-DESCRIPTION', 'HTML-IMAGE-SIZE', 'HTML-BROKEN-LOCAL-LINK'} <= rules)
        self.assertEqual(len({f['id'] for f in unsafe}), len(unsafe))
        safe = '<html lang="en"><title>Example</title><meta name="description" content="Example">' \
               '<img src="hero.webp" alt="" width="100" height="100"><form method="post">' \
               '<label for="password">Password</label><input id="password" type="password"></form></html>'
        self.assertEqual(inspect_pages({'index.html': safe}, [{'path': 'hero.webp'}]), [])
        broken_url = inspect_pages({'x.html': '<a href="http://[">Broken</a><img><img>'}, [])
        self.assertIn('HTML-URL-PARSE', {f['rule'] for f in broken_url})
        self.assertEqual(len(broken_url), len({f['id'] for f in broken_url}))

    def test_malformed_html_attributes_do_not_abort_analysis(self):
        text = '<html lang><meta name content><form method><input type="password" aria-label><img alt></form>'
        rules = {f['rule'] for f in inspect_pages({'index.html': text}, [])}
        self.assertIn('HTML-LANG', rules)
        self.assertIn('HTML-LABEL', rules)
        self.assertIn('HTML-PASSWORD-GET', rules)
        self.assertNotIn('HTML-ALT', rules)
        invalid_method = '<form method="unknown"><input type="password"></form>'
        self.assertIn('HTML-PASSWORD-GET', {f['rule'] for f in inspect_pages({'x.html': invalid_method}, [])})

    def test_static_analysis_budget_cannot_silently_pass(self):
        (self.root / 'index.html').write_text('<img>' * 1100)
        for mode in ('UI UX', 'V'):
            folder, _ = self.run_role(mode)
            self.host_evidence(folder)
            self.assertIn('Static role analysis was incomplete.', verify_run(folder)['reasons'])

    def test_design_styles_have_readable_tokens_and_visible_focus(self):
        def luminance(hexcode):
            rgb = [int(hexcode[i:i+2], 16) / 255 for i in (1, 3, 5)]
            return sum(a * (v / 12.92 if v <= .04045 else ((v + .055) / 1.055) ** 2.4)
                       for a, v in zip((.2126, .7152, .0722), rgb))
        def contrast(a, b):
            values = sorted((luminance(a), luminance(b)))
            return (values[1] + .05) / (values[0] + .05)
        original = discover(self.root)[0]['fingerprint']
        for style in ('preserve', 'apple', 'google'):
            folder, _ = self.run_role('UI UX', style=style)
            css = (folder / 'artifacts/design-tokens.css').read_text()
            tokens = dict(re.findall(r'--vpad-([\w-]+): (#[0-9a-f]{6})', css))
            self.assertGreaterEqual(contrast(tokens['text'], tokens['background']), 4.5)
            self.assertGreaterEqual(contrast(tokens['on-accent'], tokens['accent']), 4.5)
            self.assertIn(':focus-visible', css)
            self.assertIn('candidate tokens', css)
        self.assertEqual(discover(self.root)[0]['fingerprint'], original)

    def test_legal_intake_required_and_not_guessed(self):
        folder, manifest = prepare('LEGAL', self.root)
        self.assertEqual(manifest['state'], 'needs_context')
        self.assertEqual(set(manifest['missing_context']), set(CONTEXT))
        self.host_evidence(folder)
        self.assertFalse(verify_run(folder)['complete'])
        for field, value in [('operating_countries', ['']), ('contact', ' '), ('payments', [])]:
            save(self.context, {**CONTEXT, field: value})
            if field == 'payments':
                with self.assertRaises(ValueError):
                    context_from(self.context)
            else:
                folder, manifest = self.run_role('LEGAL')
                self.assertIn(field, manifest['missing_context'])

    def test_context_rejects_credentials_records_and_unknown_keys(self):
        for value in ({'api_key': 'fixture'}, {'contact': {'customer': 'record'}},
                      {'processors': [{'name': 'record'}]}, {'payments': []},
                      {'contact': 'sk_live_' + 'x' * 24}, {'contact': 'x' * 4001}):
            save(self.context, value)
            with self.assertRaises(ValueError):
                context_from(self.context)

    def test_all_is_sixteen_assessments_and_blocks_one_missing_child(self):
        before = discover(self.root)[0]['fingerprint']
        folder, manifest = self.run_role('ALL')
        self.assertEqual(set(manifest['children']), set(profiles()))
        self.assertFalse(verify_run(folder)['complete'])
        for mode, name in manifest['children'].items():
            child = folder / name
            self.assertEqual(load(child / 'run.json')['kind'], 'assessment')
            self.host_evidence(child, assessment_fail=True)
        self.assertTrue(verify_run(folder)['complete'])
        self.assertEqual(discover(self.root)[0]['fingerprint'], before)
        (folder / 'FE/evidence.json').unlink()
        self.assertFalse(verify_run(folder)['complete'])

    def test_all_rejects_mislabeled_child(self):
        folder, _ = self.run_role('ALL')
        manifest = load(folder / 'FE/run.json')
        manifest['mode'] = 'BE'
        save(folder / 'FE/run.json', manifest)
        with self.assertRaises(ValueError):
            verify_run(folder)

    def test_drafts_cannot_be_attested_as_reviewed_by_hash_alone(self):
        folder, _ = self.run_role('PO')
        evidence = load(folder / 'evidence.example.json')
        for item in evidence['artifacts']:
            item.update(status='reviewed', sha256=digest((folder / 'artifacts' / item['path']).read_bytes()))
        save(folder / 'evidence.json', evidence)
        result = verify_run(folder)
        self.assertFalse(result['complete'])
        self.assertIn('A required verification was not performed.', result['reasons'])
        self.assertTrue(any('still a draft' in item for item in result['reasons']))

    def test_stale_project_and_artifact_evidence(self):
        folder, _ = self.run_role('PO')
        self.host_evidence(folder)
        (folder / 'artifacts/requirements.md').write_text('Changed after review')
        self.assertIn('An artifact is unreviewed or its hash is stale.', verify_run(folder)['reasons'])
        folder, _ = self.run_role('PO')
        self.host_evidence(folder)
        (self.root / 'api/users.js').write_text('Changed after review')
        result = verify_run(folder)
        self.assertFalse(result['complete'])
        self.assertTrue(any('stale' in item for item in result['reasons']))
        self.assertTrue(any('assessment-only' in item for item in result['reasons']))

    def test_actual_changes_require_before_and_after_hashes(self):
        folder, _ = self.run_role('FE')
        evidence = self.host_evidence(folder)
        before = digest((self.root / 'api/users.js').read_bytes())
        (self.root / 'api/users.js').write_text('export const users = [1];\n')
        evidence['project_fingerprint'] = discover(self.root)[0]['fingerprint']
        save(folder / 'evidence.json', evidence)
        self.assertFalse(verify_run(folder)['complete'])
        evidence['implementation'] = {'status': 'changed', 'reason': 'Synthetic fixture patch.', 'changes': [
            {'path': 'api/users.js', 'before_sha256': before,
             'after_sha256': digest((self.root / 'api/users.js').read_bytes())}]}
        save(folder / 'evidence.json', evidence)
        self.assertTrue(verify_run(folder)['complete'])
        evidence['implementation']['changes'][0]['before_sha256'] = '0' * 64
        save(folder / 'evidence.json', evidence)
        self.assertFalse(verify_run(folder)['complete'])

    def test_same_size_image_changes_are_detected(self):
        folder, _ = self.run_role('PO')
        evidence = self.host_evidence(folder)
        image = self.root / 'hero.png'
        image.write_bytes(b'z' * image.stat().st_size)
        self.assertNotEqual(discover(self.root)[0]['fingerprint'], evidence['project_fingerprint'])
        self.assertFalse(verify_run(folder)['complete'])

    def test_assessment_failures_remain_open_implementation_failures_block(self):
        for mode, complete in [('V', True), ('FE', False)]:
            folder, _ = self.run_role(mode)
            evidence = self.host_evidence(folder, assessment_fail=True)
            self.assertEqual(verify_run(folder)['complete'], complete)
            evidence['remaining_work'] = []
            save(folder / 'evidence.json', evidence)
            self.assertFalse(verify_run(folder)['complete'])

    def test_not_applicable_needs_justification_and_check_set_is_exact(self):
        folder, _ = self.run_role('FE')
        evidence = self.host_evidence(folder)
        evidence['verifications'][0]['result'] = 'not_applicable'
        save(folder / 'evidence.json', evidence)
        self.assertFalse(verify_run(folder)['complete'])
        evidence['verifications'][0]['justification'] = 'Synthetic contract test with no running UI.'
        save(folder / 'evidence.json', evidence)
        self.assertTrue(verify_run(folder)['complete'])
        evidence['verifications'][0] = evidence['verifications'][1]
        save(folder / 'evidence.json', evidence)
        self.assertFalse(verify_run(folder)['complete'])

    def test_cross_session_and_path_escape_rejected(self):
        folder, _ = self.run_role('FE')
        evidence = self.host_evidence(folder)
        evidence['run_id'] = '0' * 32
        save(folder / 'evidence.json', evidence)
        with self.assertRaises(ValueError):
            verify_run(folder)
        evidence = self.host_evidence(folder)
        evidence['verifications'][0]['references'][0]['path'] = '../../outside.txt'
        save(folder / 'evidence.json', evidence)
        with self.assertRaises(ValueError):
            verify_run(folder)

    def test_explicit_external_run_scope_and_output_no_overwrite(self):
        output = Path(self.temp.name) / 'external'
        folder, _ = self.run_role('PO', output=output)
        with self.assertRaises(ValueError):
            verify_run(folder)
        self.assertFalse(verify_run(folder, project=self.root)['complete'])
        with self.assertRaises(FileExistsError):
            self.run_role('PO', output=output)
        for output in (self.root, self.root / 'reports' / '.vpad' / 'run'):
            with self.assertRaises(ValueError):
                self.run_role('PO', output=output)

    def test_sensitive_files_and_symlinks_not_read(self):
        (self.root / '.env').write_text('DO_NOT_READ_OR_COPY')
        inventory, texts = discover(self.root)
        self.assertNotIn('.env', texts)
        self.assertNotIn('DO_NOT_READ_OR_COPY', json.dumps(inventory))
        folder, _ = self.run_role('PO')
        self.host_evidence(folder)
        self.assertTrue(verify_run(folder)['complete'])
        try:
            (self.root / 'linked.py').symlink_to(self.context)
        except (OSError, NotImplementedError):
            self.skipTest('Symlinks unavailable to this platform/account')
        folder, _ = self.run_role('PO')
        self.host_evidence(folder)
        self.assertFalse(verify_run(folder)['complete'])
        with self.assertRaises(ValueError):
            self.run_role('PO', output=self.root / 'linked.py' / 'run')

    def test_missing_scanner_remains_blocked(self):
        with patch('vpad.integrations._executable', return_value=None):
            report = audit(self.root, ['code'])
        with patch('vpad.agents.audit', return_value=report):
            folder, _ = self.run_role('V', scanners=['code'])
        self.host_evidence(folder)
        self.assertIn('A requested scanner is unavailable or incomplete.', verify_run(folder)['reasons'])

    def test_vi_import_redacts_free_text_requires_all_dispositions(self):
        report = scan(self.root)
        self.assertTrue(report['findings'])
        sentinel = 'PRIVATE_FIXTURE_PAYLOAD_NEVER_COPY'
        report['findings'][0]['evidence'] = sentinel
        report['findings'][0]['title'] = sentinel
        source = Path(self.temp.name) / 'report.json'
        save(source, report)
        folder, manifest = self.run_role('VI', assessment=source)
        self.assertTrue(all(key.startswith('IMPORTED-') for key in manifest['finding_ids']))
        for path in folder.rglob('*'):
            if path.is_file():
                self.assertNotIn(sentinel, path.read_text(encoding='utf-8'))
        evidence = self.host_evidence(folder)
        self.assertTrue(verify_run(folder)['complete'])
        evidence['finding_dispositions'][0]['status'] = 'deferred'
        save(folder / 'evidence.json', evidence)
        self.assertFalse(verify_run(folder)['complete'])
        report['project'] = self.temp.name
        save(source, report)
        with self.assertRaises(ValueError):
            self.run_role('VI', assessment=source)

    def test_no_target_commands_executed_and_private_artifacts(self):
        with patch('subprocess.run', side_effect=AssertionError('No target code may run')), \
             patch('subprocess.Popen', side_effect=AssertionError('No target process may start')):
            # Existing scanner uses its bounded process wrapper only for fixed git metadata.
            with patch('vpad.project._commit', return_value=None), patch('vpad.scanner._commit', return_value=None):
                folder, _ = self.run_role('QA')
        self.assertEqual((folder / '.gitignore').read_text().strip(), '*')
        if __import__('os').name != 'nt':
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            self.assertEqual((folder / 'run.json').stat().st_mode & 0o777, 0o600)

    def test_discovery_budgets_binary_and_unsupported_inputs(self):
        from vpad.project import read_regular
        from vpad.scanner import MAX_FILE
        (self.root / 'large.png').write_bytes(b'x' * (MAX_FILE + 1))
        (self.root / 'binary.py').write_bytes(b'not text\0')
        (self.root / 'unsupported.bin').write_bytes(b'unsupported')
        (self.root / 'service.csproj').write_text('<Project/>')
        (self.root / 'package.json').write_text('not json')
        inventory, texts = discover(self.root)
        self.assertIn('.NET', inventory['stacks'])
        self.assertNotIn('binary.py', texts)
        self.assertNotIn('unsupported.bin', inventory['files'])
        self.assertTrue(inventory['coverage']['skipped'])
        self.assertIsNone(next(a for a in inventory['assets'] if a['path'] == 'large.png')['sha256'])
        with self.assertRaises(ValueError):
            read_regular(self.root / 'large.png')
        with self.assertRaises(ValueError):
            discover(self.context)
        with patch('vpad.project.MAX_FILES', 1):
            self.assertTrue(discover(self.root)[0]['coverage']['truncated'])
        folder, _ = self.run_role('PERF')
        self.host_evidence(folder)
        self.assertFalse(verify_run(folder)['complete'])

    def test_import_rejects_incomplete_or_unsafe_locations(self):
        source = Path(self.temp.name) / 'report.json'
        for location in ('../outside.py', '/outside.py', 'C:\\outside.py', 'bad\nname.py'):
            report = scan(self.root)
            report['findings'][0]['path'] = location
            save(source, report)
            with self.assertRaises(ValueError):
                self.run_role('VI', assessment=source)
        report = scan(self.root)
        report['scope']['truncated'] = True
        save(source, report)
        with self.assertRaises(ValueError):
            self.run_role('VI', assessment=source)
        report['scope']['truncated'] = False
        report['findings'][0]['line'] = -1
        save(source, report)
        with self.assertRaises(ValueError):
            self.run_role('VI', assessment=source)

    def test_source_scan_truncation_cannot_complete(self):
        report = scan(self.root)
        report['scope']['truncated'] = True
        with patch('vpad.agents.scan', return_value=report):
            folder, _ = self.run_role('V')
        self.host_evidence(folder)
        self.assertIn('The role source scan was truncated.', verify_run(folder)['reasons'])

    def test_documented_role_contracts_and_init_intake(self):
        from vpad.cli import initialize
        document = (Path(__file__).resolve().parents[1] / 'docs/agents.md').read_text(encoding='utf-8')
        for mode, profile in profiles().items():
            self.assertIn('`VPAD ' + mode + '`', document)
            for artifact in profile['artifacts']:
                self.assertIn('`' + artifact + '`', document)
        workspace = initialize(self.root)
        context = context_from(workspace / 'context.example.json')
        self.assertEqual(context['design_style'], 'preserve')

    def test_cli_run_verify_alias_and_invalid_context(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(main(['run', 'UI', 'UX', '--project', str(self.root), '--style', 'apple']), 0)
        self.assertIn('preparation is not completion', output.getvalue())
        folder = next((self.root / '.vpad/runs').iterdir())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['verify-run', str(folder), '--format', 'json']), 1)
        self.host_evidence(folder)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['verify-run', str(folder)]), 0)
        save(self.context, {'api_key': 'fixture'})
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['run', 'PO', '--project', str(self.root), '--context', str(self.context)]), 2)


def make_preparation_test(mode):
    def test(self):
        folder, manifest = self.run_role(mode)
        self.assertEqual(manifest['mode'], mode)
        self.assertEqual(manifest['kind'], profiles()[mode]['kind'])
        self.assertEqual(manifest['state'], 'handoff_required')
        self.assertEqual(set(p.name for p in (folder / 'artifacts').iterdir()), set(profiles()[mode]['artifacts']))
        self.assertTrue(set(f['domain'] for f in load(folder / 'observations.json')) <= set(modes()[mode]['domains']))
        self.assertFalse(verify_run(folder)['complete'])
        self.assertIn(profiles()[mode]['steps'][0], (folder / 'HANDOFF.md').read_text(encoding='utf-8'))
    return test


def make_completion_test(mode):
    def test(self):
        folder, _ = self.run_role(mode)
        self.host_evidence(folder)
        result = verify_run(folder)
        self.assertTrue(result['complete'], result['reasons'])
    return test


for _mode in profiles():
    setattr(AgentTests, 'test_prepare_' + _mode.replace(' ', '_'), make_preparation_test(_mode))
    setattr(AgentTests, 'test_complete_' + _mode.replace(' ', '_'), make_completion_test(_mode))
