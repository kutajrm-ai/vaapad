import json
import tempfile
import unittest
from pathlib import Path

from vpad.catalog import controls
from vpad.integrations import RULES
from vpad.snapshot import CODE_EXTENSIONS, LANGUAGES, snapshot


class ExpandedCatalogTests(unittest.TestCase):
    def test_every_rule_has_positive_and_safe_fixtures_and_valid_control(self):
        cases = json.loads((Path(__file__).parent / 'fixtures' / 'semgrep_cases.json').read_text())
        self.assertEqual({c['rule'] for c in cases}, set(RULES))
        self.assertEqual(len(cases), len(RULES))
        self.assertEqual(len(RULES), 32)
        valid = {c['id'] for c in controls()}
        for case in cases:
            rule = RULES[case['rule']]
            self.assertIn(rule['metadata']['control'], valid)
            self.assertTrue(case['unsafe'])
            self.assertTrue(case['safe'])
            self.assertNotEqual(case['unsafe'], case['safe'])
            self.assertTrue(set(rule['languages']) <= set(LANGUAGES))
            self.assertTrue(any(Path(case['filename']).suffix in LANGUAGES[lang] for lang in rule['languages']))

    def test_snapshot_and_catalog_cover_exactly_the_same_languages(self):
        self.assertEqual({lang for r in RULES.values() for lang in r['languages']}, set(LANGUAGES))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'app'
            target = Path(directory) / 'snapshot'
            root.mkdir()
            for index, extension in enumerate(sorted(CODE_EXTENSIONS)):
                (root / f'input{index}{extension}').write_text('synthetic source')
            selected, coverage = snapshot(root, target, 'code')
            self.assertEqual({Path(p).suffix for p in selected}, CODE_EXTENSIONS)
            self.assertFalse(coverage['truncated'])


if __name__ == '__main__':
    unittest.main()
