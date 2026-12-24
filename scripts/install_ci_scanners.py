"""Install checksum-pinned Linux x86-64 CI tools. Never run this against target code."""

import argparse
import hashlib
import io
import os
import platform
import tarfile
import urllib.request
from pathlib import Path

MAX_BYTES = 128 * 1024 * 1024
TOOLS = {
    'gitleaks': {
        'version': '8.30.1',
        'url': 'https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz',
        'sha256': '551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb',
        'member': 'gitleaks',
    },
    'osv-scanner': {
        'version': '2.8.1',
        'url': 'https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64',
        'sha256': '57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f',
    },
}


def verified_binary(spec):
    request = urllib.request.Request(spec['url'], headers={'User-Agent': 'VAAPAD-CI/0.3'})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES or hashlib.sha256(data).hexdigest() != spec['sha256']:
        raise ValueError('Scanner release size or checksum verification failed.')
    if 'member' in spec:
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            member = archive.getmember(spec['member'])
            if not member.isfile() or member.size > MAX_BYTES:
                raise ValueError('Scanner archive member must be a bounded regular file.')
            # Read the known member only; never extract archive paths or symlinks.
            handle = archive.extractfile(member)
            if handle is None:
                raise ValueError('Scanner archive member is missing.')
            with handle:
                data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES or not data.startswith(b'\x7fELF'):
        raise ValueError('Expected a Linux scanner executable.')
    return data


def install(destination, verify_only=False):
    if not verify_only and (platform.system() != 'Linux' or platform.machine() not in {'x86_64', 'AMD64'}):
        raise ValueError('CI installer supports Linux x86-64 only; use official local installation instructions.')
    destination = Path(destination)
    if not verify_only:
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, spec in TOOLS.items():
        data = verified_binary(spec)
        if not verify_only:
            # Refuse existing files, including symlinks, instead of replacing tools.
            fd = os.open(destination / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(data)
        print(f"Verified {name} {spec['version']} release checksum.")


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('destination')
    parser.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    install(args.destination, args.verify_only)
