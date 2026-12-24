"""Copy only bounded, regular scanner inputs into a private, config-free snapshot."""

import os
import json
import stat
from pathlib import Path

from .scanner import EXCLUDED, MAX_FILE, MAX_FILES, MAX_TOTAL
from .catalog import asset

LANGUAGES = json.loads(asset('languages.json'))
CODE_EXTENSIONS = {extension for extensions in LANGUAGES.values() for extension in extensions}
LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
             "Cargo.lock", "composer.lock", "poetry.lock", "Pipfile.lock", "uv.lock",
             "requirements.txt", "go.sum", "packages.lock.json", "Gemfile.lock", "pubspec.lock"}


def snapshot(root, destination, kind):
    copied = []
    coverage = {"files": 0, "bytes": 0, "skipped": 0, "truncated": False,
                "excluded_directories": sorted(EXCLUDED), "input_kind": kind}
    considered = 0

    def walk_error(_):
        coverage['skipped'] += 1

    for directory, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        for name in list(dirs):
            path = Path(directory, name)
            if name in EXCLUDED or path.is_symlink():
                if path.is_symlink():
                    coverage['skipped'] += 1
                dirs.remove(name)
        dirs.sort()
        for name in sorted(names):
            considered += 1
            if considered > MAX_FILES:
                coverage['truncated'] = True
                return copied, coverage
            source = Path(directory, name)
            wanted = name in LOCKFILES if kind == "dependencies" else source.suffix.lower() in CODE_EXTENSIONS
            if not wanted:
                continue
            if source.is_symlink():
                coverage['skipped'] += 1
                continue
            try:
                info = source.stat()
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
                    coverage['skipped'] += 1
                    continue
                fd = os.open(source, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
                with os.fdopen(fd, 'rb') as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        coverage['skipped'] += 1
                        continue
                    data = handle.read(min(MAX_FILE, MAX_TOTAL - coverage['bytes']) + 1)
                if len(data) > MAX_TOTAL - coverage['bytes']:
                    coverage['truncated'] = True
                    return copied, coverage
                if len(data) > MAX_FILE or b'\x00' in data:
                    coverage['skipped'] += 1
                    continue
                data.decode('utf-8')
                relative = source.relative_to(root)
                target = destination / relative
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with target.open('xb') as handle:
                    os.chmod(target, 0o600)
                    handle.write(data)
                copied.append(relative.as_posix())
                coverage['files'] += 1
                coverage['bytes'] += len(data)
            except (OSError, UnicodeError):
                coverage['skipped'] += 1
    return copied, coverage
