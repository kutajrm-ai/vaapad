# Contributing

Keep the core dependency-free and the workflow portable. New checks must describe
scope, failure modes, safe verification, evidence and limitations. Do not mark a
missing regex match as proof that a security control works. Never add telemetry,
unbounded subprocesses, automatic network probing or app-code execution to scans.

For changes, run:

```bash
python3 -m unittest discover -s tests -v
python3 -m vpad list
python3 -m pip wheel . --no-deps --wheel-dir dist
```

Add meaningful regression tests for detection, redaction, isolation, file handling
or gate behavior affected by the change. Adapter changes must also run the opt-in
live tests documented in `docs/scanners.md`. Tests with external tools are skipped
by default so normal tests stay offline and dependency-free. Use synthetic credentials only, assembled
from clearly marked example parts so they cannot be mistaken for active keys.

When editing `vpad/data/controls.json`, preserve stable IDs and regenerate
`docs/checklist.md` using `python3 scripts/render_checklist.py`. Keep mode domains
valid. Changes to the report contract need an explicit schema migration strategy.
Do not silently omit controls to make a gate pass.

Use current primary sources for standards and law, cite them and record remaining
uncertainty. Do not copy protected standards text or add unverified marketing
claims. Discuss major new dependencies and execution capabilities before adding them.
