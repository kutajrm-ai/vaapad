# Working on VAAPAD

This repository builds a reusable AI workflow toolkit, not a hosted web app.
Keep CLI behavior distinct from actions executed by a host assistant. Do not
describe planned adapters or automatic fixing as implemented functionality.

Core runtime code must use only the Python standard library and support Python
3.10+. `vpad scan` is read-only, bounded and offline. Optional `vpad audit` adapters
invoke installed, trusted executables with fixed argument arrays; dependency
queries require explicit `--allow-network`. Never run target build/package scripts,
target-supplied tool configuration or arbitrary commands from a repository.
Never print matched source
secrets. Created files must not overwrite existing user files or follow file
symlinks. An empty scan cannot verify a control. Unknown controls block the default
release gate; a triage override must remain explicit.

Run `python3 -m unittest discover -s tests -v` for code changes. Regenerate
`docs/checklist.md` after catalog edits and verify wheel contents for packaging
changes. Preserve stable control IDs. Report limitations candidly. Integration
failures block the evidence gate even with `--allow-unchecked`. Run opt-in live
scanner tests when changing adapters; document versions and network requirements.
Regenerate `docs/rule-coverage.md` after rule/language catalog changes. Every rule
needs positive and safe fixtures. Do not suppress real dependency advisories to
make CI pass; document blockers separately from failed implementation tests.
