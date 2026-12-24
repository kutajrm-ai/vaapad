import base64
import csv
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts.build_semgrep_wheel import BUILD, DIST_INFO, REPAIRS, VERSION, download, rebuild, repair_metadata


class WheelRepairTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = {'url': 'https://example.invalid/semgrep.whl', 'sha256': 'synthetic-test-checksum'}

    def metadata(self):
        return ('Metadata-Version: 2.4\nName: semgrep\nVersion: ' + VERSION +
                '\nRequires-Dist: mcp==1.29.0\nRequires-Dist: wcmatch~=8.3\n\nDescription\n').encode()

    def wheel(self, extra=None):
        target = self.root / 'upstream.whl'
        with zipfile.ZipFile(target, 'w') as archive:
            archive.writestr(f'{DIST_INFO}/METADATA', self.metadata())
            archive.writestr(f'{DIST_INFO}/WHEEL', 'Wheel-Version: 1.0\nTag: py3-none-any\n')
            archive.writestr(f'{DIST_INFO}/RECORD', 'old-record')
            archive.writestr('semgrep/bin/engine', b'unchanged-upstream-engine')
            archive.writestr(f'{DIST_INFO}/LICENSE', 'Upstream license preserved')
            if extra:
                archive.writestr(extra, b'unexpected')
        return target

    def test_exact_pins_change_and_distribution_identity_is_preserved(self):
        result = repair_metadata(self.metadata()).decode()
        self.assertIn('Name: semgrep\nVersion: ' + VERSION, result)
        for old, new in REPAIRS.items():
            self.assertNotIn('Requires-Dist: ' + old, result)
            self.assertIn('Requires-Dist: ' + new, result)
        for old in ['mcp==1.29.0', 'wcmatch~=8.3']:
            with self.assertRaises(ValueError):
                repair_metadata(self.metadata().replace(old.encode(), b'unexpected==1'))
        with self.assertRaises(ValueError):
            repair_metadata(self.metadata().replace(b'Name: semgrep', b'Name: different'))

    def test_rebuild_preserves_code_and_license_and_verifies_every_record(self):
        source = self.wheel()
        output = self.root / 'repaired.whl'
        rebuild(source, output, self.source)
        with zipfile.ZipFile(output) as archive:
            self.assertEqual(archive.read('semgrep/bin/engine'), b'unchanged-upstream-engine')
            self.assertEqual(archive.read(f'{DIST_INFO}/LICENSE'), b'Upstream license preserved')
            self.assertIn(f'Build: {BUILD}', archive.read(f'{DIST_INFO}/WHEEL').decode())
            provenance = json.loads(archive.read(f'{DIST_INFO}/VAAPAD_DEPENDENCY_REPAIR.json'))
            self.assertEqual(provenance['source'], self.source)
            self.assertEqual(provenance['requirements'], REPAIRS)
            rows = list(csv.reader(io.StringIO(archive.read(f'{DIST_INFO}/RECORD').decode())))
            self.assertEqual({row[0] for row in rows}, set(archive.namelist()))
            for name, digest, size in rows:
                if name.endswith('/RECORD'):
                    self.assertEqual((digest, size), ('', ''))
                    continue
                data = archive.read(name)
                expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b'=').decode()
                self.assertEqual(digest, 'sha256=' + expected)
                self.assertEqual(int(size), len(data))
        second = self.root / 'second.whl'
        rebuild(source, second, self.source)
        self.assertEqual(output.read_bytes(), second.read_bytes())

    def test_unsafe_entries_and_existing_outputs_are_rejected(self):
        source = self.wheel(extra='../escape')
        output = self.root / 'out.whl'
        with self.assertRaises(ValueError):
            rebuild(source, output, self.source)
        source.unlink()
        source = self.wheel()
        output.write_bytes(b'user-owned-file')
        with self.assertRaises(FileExistsError):
            rebuild(source, output, self.source)
        self.assertEqual(output.read_bytes(), b'user-owned-file')

    def test_download_verifies_digest_and_size(self):
        data = b'synthetic-wheel'
        source = {'url': 'https://example.invalid/wheel', 'sha256': hashlib.sha256(data).hexdigest()}
        with patch('scripts.build_semgrep_wheel.urllib.request.urlopen', return_value=io.BytesIO(data)):
            download(source, self.root / 'download.whl')
        with patch('scripts.build_semgrep_wheel.urllib.request.urlopen', return_value=io.BytesIO(b'wrong')), self.assertRaises(ValueError):
            download(source, self.root / 'wrong.whl')
        with patch('scripts.build_semgrep_wheel.urllib.request.urlopen', return_value=io.BytesIO(data)), \
             patch('scripts.build_semgrep_wheel.MAX_DOWNLOAD', 1), self.assertRaises(ValueError):
            download(source, self.root / 'large.whl')


if __name__ == '__main__':
    unittest.main()
