"""Generate rule coverage from the actual bundled rule catalog."""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
rules = json.loads((root / 'vpad/data/semgrep-rules.json').read_text())['rules']
languages = json.loads((root / 'vpad/data/languages.json').read_text())
lines = ['# Code rule coverage', '',
         f'{len(rules)} original structural rules across {len(languages)} language parsers.',
         'Each rule has positive and safe fixtures exercised by the opt-in live tests.',
         'These are review leads, not comprehensive framework verification or proof of exploitability.', '',
         '| Language | Selected extensions |', '| --- | --- |']
for language, extensions in languages.items():
    lines.append(f"| {language} | {', '.join(extensions)} |")
lines += ['', '| Rule | Languages | Framework / API | Control |', '| --- | --- | --- | --- |']
for rule in rules:
    meta = rule['metadata']
    lines.append(f"| {rule['id']} | {', '.join(rule['languages'])} | {meta.get('framework', 'Language/API pattern')} | {meta['control']} |")
lines += ['', 'Only selected extensions are copied into the code snapshot. Other languages,',
          'framework behavior, runtime permissions and cross-file data flows require further review.',
          'Semgrep Community Edition parser maturity and supported syntax vary by language;',
          'parse errors and missing selected files remain partial coverage.', '']
content = '\n'.join(lines)
target = root / 'docs/rule-coverage.md'
if '--check' in sys.argv:
    if not target.exists() or target.read_text() != content:
        raise SystemExit('Rule coverage documentation is stale; run scripts/render_rule_coverage.py')
else:
    target.write_text(content, encoding='utf-8')
