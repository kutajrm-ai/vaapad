"""Bounded source discovery for host-assistant workflows; never execute target code."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path

from .scanner import EXCLUDED, MAX_FILE, MAX_FILES, MAX_TOTAL, _commit

TEXT = {'.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.go', '.java', '.cs', '.php', '.rb',
        '.kt', '.kts', '.swift', '.rs', '.dart', '.sql', '.html', '.css', '.scss', '.json', '.yaml',
        '.yml', '.toml', '.md', '.xml', '.tf', '.conf', '.ini', '.txt', '.gradle', '.csproj', '.plist'}
ASSETS = {'.png', '.jpg', '.jpeg', '.webp', '.avif', '.svg', '.gif', '.woff', '.woff2'}
MARKERS = {'pyproject.toml': 'Python', 'package.json': 'Node/web', 'go.mod': 'Go', 'Cargo.toml': 'Rust',
           'composer.json': 'PHP', 'Gemfile': 'Ruby', 'pubspec.yaml': 'Flutter/Dart',
           'AndroidManifest.xml': 'Android', 'Info.plist': 'Apple mobile', 'Dockerfile': 'Docker'}


def digest(value):
    return hashlib.sha256(value).hexdigest()


def read_regular(path, limit=MAX_FILE):
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Symbolic-link input is not permitted.')
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('Input is not a bounded regular file.')
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Input exceeds its read budget.')
    return data


def discover(project):
    root = Path(project).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Project must be a directory.')
    records, texts, assets, skipped = {}, {}, [], []
    considered = total = 0
    truncated = False

    def walk_error(_):
        skipped.append({'reason': 'directory unreadable'})

    for directory, dirs, names in os.walk(root, followlinks=False, onerror=walk_error):
        for name in list(dirs):
            path = Path(directory, name)
            if name in EXCLUDED:
                dirs.remove(name)
            elif path.is_symlink() or root not in path.resolve().parents:
                skipped.append({'path': path.relative_to(root).as_posix(), 'reason': 'linked directory'})
                dirs.remove(name)
        dirs.sort()
        for name in sorted(names):
            considered += 1
            if considered > MAX_FILES or total >= MAX_TOTAL:
                truncated = True
                break
            path = Path(directory, name)
            relative = path.relative_to(root).as_posix()
            if name.startswith('.env') or path.suffix.lower() in {'.pem', '.key', '.p12', '.pfx'}:
                skipped.append({'path': relative, 'reason': 'sensitive file not read'})
                continue
            if path.is_symlink():
                skipped.append({'path': relative, 'reason': 'symlink file'})
                continue
            if path.suffix.lower() in ASSETS:
                try:
                    info = path.stat()
                    if stat.S_ISREG(info.st_mode):
                        data = read_regular(path, min(MAX_FILE, MAX_TOTAL - total))
                        total += len(data)
                        hashed = digest(data)
                        assets.append({'path': relative, 'bytes': info.st_size, 'format': path.suffix.lower(), 'sha256': hashed})
                        records[relative] = {'sha256': hashed, 'bytes': len(data)}
                except (OSError, ValueError):
                    assets.append({'path': relative, 'bytes': path.stat().st_size, 'format': path.suffix.lower(), 'sha256': None})
                    skipped.append({'path': relative, 'reason': 'asset unreadable or size limit'})
                continue
            if path.suffix.lower() not in TEXT and name not in MARKERS and name != '.htaccess':
                continue
            try:
                data = read_regular(path, min(MAX_FILE, MAX_TOTAL - total))
                total += len(data)
                if b'\0' in data:
                    raise ValueError('Binary input.')
                text = data.decode('utf-8')
                records[relative] = {'sha256': digest(data), 'bytes': len(data)}
                texts[relative] = text
            except (OSError, ValueError, UnicodeError):
                skipped.append({'path': relative, 'reason': 'unreadable, binary, or size limit'})
        if truncated:
            break
    hashes = {name: item['sha256'] for name, item in records.items()}
    fingerprint = digest(json.dumps({'files': hashes, 'assets': assets}, sort_keys=True).encode())
    stacks = sorted({label for name in records for marker, label in MARKERS.items() if Path(name).name == marker})
    if any(name.endswith('.html') for name in records):
        stacks.append('Static HTML candidates')
    if any(name.endswith('.csproj') for name in records):
        stacks.append('.NET')
    frameworks = set()
    for name, text in texts.items():
        if Path(name).name != 'package.json':
            continue
        try:
            package = json.loads(text)
            for section in ('dependencies', 'devDependencies'):
                values = package.get(section, {})
                if isinstance(values, dict):
                    for key, label in {'react': 'React', 'next': 'Next.js', 'express': 'Express',
                                       'vue': 'Vue', '@angular/core': 'Angular', 'react-native': 'React Native'}.items():
                        if key in values:
                            frameworks.add(label)
        except (ValueError, AttributeError):
            pass
    tests = sorted(name for name in records if re.search(r'(^|/)(tests?|__tests__)(/|\.)|(?:\.test|\.spec)\.', name))
    routes = sorted(name for name in records if re.search(r'(^|/)(app|pages|routes|controllers|api)/', name))
    databases = sorted(name for name in records if Path(name).suffix == '.sql' or 'prisma' in Path(name).parts)
    deployments = sorted(name for name in records if Path(name).name == 'Dockerfile' or name.startswith('.github/workflows/') or Path(name).suffix == '.tf')
    public = {'project': str(root), 'commit': _commit(root), 'fingerprint': fingerprint, 'files': records,
              'assets': assets, 'stacks': stacks, 'frameworks': sorted(frameworks), 'test_files': tests,
              'route_files': routes, 'database_files': databases, 'deployment_files': deployments,
              'coverage': {'files': len(records), 'bytes': total, 'considered': considered,
                           'truncated': truncated, 'skipped': skipped}}
    return public, texts
