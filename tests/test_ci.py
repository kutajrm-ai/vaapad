import contextlib
import hashlib
import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.ci_scan import evaluate, inventory, summarize
from scripts.install_ci_scanners import install, verified_binary
from vpad.integrations import audit


class InstallerTests(unittest.TestCase):
    def response(self, data):
        return patch('scripts.install_ci_scanners.urllib.request.urlopen', return_value=io.BytesIO(data))

    def spec(self, data, **kwargs):
        return {'url': 'https://example.invalid/tool', 'sha256': hashlib.sha256(data).hexdigest(), **kwargs}

    def test_binary_checksum_and_format(self):
        data = b'\x7fELFsynthetic'
        with self.response(data):
            self.assertEqual(verified_binary(self.spec(data)), data)
        with self.response(data), self.assertRaises(ValueError):
            verified_binary(self.spec(b'wrong'))
        with self.response(b'not an executable'), self.assertRaises(ValueError):
            verified_binary(self.spec(b'not an executable'))
        with self.response(data), patch('scripts.install_ci_scanners.MAX_BYTES', 4), self.assertRaises(ValueError):
            verified_binary(self.spec(data))

    def archive(self, symlink=False):
        result = io.BytesIO()
        with tarfile.open(fileobj=result, mode='w:gz') as archive:
            extra = tarfile.TarInfo('../../must-not-extract')
            extra.size = 4
            archive.addfile(extra, io.BytesIO(b'nope'))
            member = tarfile.TarInfo('gitleaks')
            if symlink:
                member.type = tarfile.SYMTYPE
                member.linkname = '/outside/file'
                archive.addfile(member)
            else:
                member.size = 8
                archive.addfile(member, io.BytesIO(b'\x7fELFtest'))
        return result.getvalue()

    def test_tar_member_read_never_extracts_paths_or_links(self):
        data = self.archive()
        with self.response(data):
            self.assertEqual(verified_binary(self.spec(data, member='gitleaks')), b'\x7fELFtest')
        data = self.archive(True)
        with self.response(data), self.assertRaises(ValueError):
            verified_binary(self.spec(data, member='gitleaks'))

    def test_install_refuses_existing_tools(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch('scripts.install_ci_scanners.platform.system', return_value='Linux'), \
             patch('scripts.install_ci_scanners.platform.machine', return_value='x86_64'), \
             patch('scripts.install_ci_scanners.verified_binary', return_value=b'\x7fELFtest'), \
             contextlib.redirect_stdout(io.StringIO()):
            install(directory)
            with self.assertRaises(FileExistsError):
                install(directory)
            self.assertEqual((Path(directory) / 'gitleaks').read_bytes(), b'\x7fELFtest')


class CiPolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        with patch('vpad.integrations._executable', return_value=None):
            self.report = audit(self.temp.name, ['code', 'secrets'])

    def complete(self):
        for item in self.report['scanner_runs']:
            item.update(status='completed', version='1.0.0', coverage={})

    def test_missing_scanners_block(self):
        self.assertEqual(evaluate(self.report, ['code', 'secrets']), 2)
        self.complete()
        self.assertEqual(evaluate(self.report, ['code', 'secrets', 'dependencies']), 2)

    def test_high_external_findings_fail_and_local_leads_remain_reviewable(self):
        self.complete()
        finding = {'id': 'synthetic', 'control': 'SECURITY-08', 'status': 'suspected', 'severity': 'high'}
        self.report['findings'].append(finding)
        self.assertEqual(evaluate(self.report, ['code', 'secrets']), 0)
        finding['scanner'] = 'semgrep'
        self.assertEqual(evaluate(self.report, ['code', 'secrets']), 1)

    def test_summary_omits_paths_and_source(self):
        self.complete()
        self.report['findings'].append({'scanner': 'gitleaks', 'path': 'PRIVATE_PATH', 'evidence': 'PRIVATE_SECRET'})
        with contextlib.redirect_stdout(io.StringIO()) as output:
            summarize(self.report)
        self.assertNotIn('PRIVATE_', output.getvalue())

    def test_inventory_has_pins_without_urls(self):
        result = inventory()
        self.assertTrue(result.strip())
        self.assertNotIn('://', result)
        self.assertTrue(all('==' in line for line in result.splitlines()))


if __name__ == '__main__':
    unittest.main()
