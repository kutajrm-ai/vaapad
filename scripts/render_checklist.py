"""Generate the human-readable catalog; --check detects documentation drift."""

import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
catalog = json.loads((root / 'vpad/data/controls.json').read_text(encoding='utf-8'))
lines = ['# Complete starting checklist', '',
         'These 110 original checks are a starting list. They are not all executed by',
         'the local scanner, an exhaustive assessment, or a certification.', '',
         'For every applicable item record status, redacted evidence, verification,',
         'owner, remediation and remaining risk. Unknown items remain open.', '']
for domain in dict.fromkeys(c['domain'] for c in catalog):
    lines += [f'## {domain.title()}', '']
    for c in catalog:
        if c['domain'] == domain:
            lines += [f"- **{c['id']} — {c['title']}**: {c['verify']}"]
    lines.append('')
content = '\n'.join(lines)
target = root / 'docs/checklist.md'
if '--check' in sys.argv:
    if not target.exists() or target.read_text(encoding='utf-8') != content:
        raise SystemExit('Checklist documentation is stale; run python3 scripts/render_checklist.py')
else:
    target.write_text(content, encoding='utf-8')
