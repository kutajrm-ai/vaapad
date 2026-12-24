"""Build a traceable Semgrep wheel with security-repaired dependency requirements.

The upstream code, engine, distribution name/version and advisory matching remain
unchanged. The wheel build tag and provenance distinguish this packaging repair.
"""

import argparse
import base64
import csv
import copy
import hashlib
import io
import json
import platform
import re
import stat
import tempfile
import urllib.request
import zipfile
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

VERSION = '1.190.0'
BUILD = '1vpad1'
DIST_INFO = f'semgrep-{VERSION}.dist-info'
REPAIRS = {'mcp==1.29.0': 'mcp==1.30.0', 'wcmatch~=8.3': 'wcmatch==13.0.2'}
MAX_DOWNLOAD = 128 * 1024 * 1024
MAX_UNPACKED = 1024 * 1024 * 1024
SOURCES = {
    'linux-x86_64': {
        'url': 'https://files.pythonhosted.org/packages/3f/42/7f8434f18c4a915ef59b444d074ad8a57cbec65d45df284f21654f94789d/semgrep-1.190.0-cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-manylinux_2_34_x86_64.whl',
        'sha256': '6a93bd55b979c9bbb9297bc30d6df287e38ddb77fc4102ea03247075d751cadb',
    },
    'macos-arm64': {
        'url': 'https://files.pythonhosted.org/packages/cc/77/be85c2d82c1a2641c04c3fc8416790e30859eb8f1d454de755119cd38b51/semgrep-1.190.0-cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-macosx_11_0_arm64.whl',
        'sha256': 'ca7376c3494760108044fed59025a2ea96259fb4de16d0fd1f585d4a61bc6999',
    },
}


def repair_metadata(data):
    metadata = BytesParser().parsebytes(data)
    if metadata.get('Name', '').lower() != 'semgrep' or metadata.get('Version') != VERSION:
        raise ValueError('Unexpected upstream distribution identity.')
    lines = data.decode('utf-8').splitlines()
    for old, new in REPAIRS.items():
        original = 'Requires-Dist: ' + old
        if lines.count(original) != 1:
            raise ValueError('Expected upstream dependency pin is missing or duplicated.')
        lines[lines.index(original)] = 'Requires-Dist: ' + new
    return ('\n'.join(lines) + '\n').encode('utf-8')


def download(source, destination):
    digest, size = hashlib.sha256(), 0
    request = urllib.request.Request(source['url'], headers={'User-Agent': 'VAAPAD-Dependency-Repair/1'})
    with urllib.request.urlopen(request, timeout=30) as response, Path(destination).open('xb') as output:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_DOWNLOAD:
                raise ValueError('Upstream wheel exceeds its size budget.')
            digest.update(chunk)
            output.write(chunk)
    if digest.hexdigest() != source['sha256']:
        raise ValueError('Upstream Semgrep wheel checksum mismatch.')


def rebuild(upstream, destination, source):
    """Stream known files into a new wheel and regenerate every RECORD hash."""
    record = f'{DIST_INFO}/RECORD'
    metadata_path, wheel_path = f'{DIST_INFO}/METADATA', f'{DIST_INFO}/WHEEL'
    provenance_path = f'{DIST_INFO}/VAAPAD_DEPENDENCY_REPAIR.json'
    with zipfile.ZipFile(upstream) as original:
        names = original.namelist()
        if len(names) != len(set(names)) or len(names) > 10000 or sum(i.file_size for i in original.infolist()) > MAX_UNPACKED:
            raise ValueError('Invalid or oversized upstream wheel.')
        for info in original.infolist():
            path = PurePosixPath(info.filename)
            if path.is_absolute() or '..' in path.parts or '\\' in info.filename or stat.S_ISLNK(info.external_attr >> 16):
                raise ValueError('Unsafe upstream wheel entry.')
        if any(name not in names for name in (record, metadata_path, wheel_path)):
            raise ValueError('Expected upstream wheel metadata is missing.')
        if any(name in names for name in (record + '.jws', record + '.p7s', provenance_path)):
            raise ValueError('Signed or already repaired wheels need separate review.')
        if original.getinfo(metadata_path).file_size > 1_000_000 or original.getinfo(wheel_path).file_size > 10000:
            raise ValueError('Oversized upstream metadata.')
        metadata = repair_metadata(original.read(metadata_path))
        wheel = original.read(wheel_path).decode('utf-8')
        if re.search(r'^Build:', wheel, re.MULTILINE):
            raise ValueError('Unexpected upstream wheel build tag.')
        wheel = (wheel.rstrip() + f'\nBuild: {BUILD}\n').encode('utf-8')
        provenance = (json.dumps({'schema_version': 1, 'upstream_version': VERSION, 'build': BUILD,
                                 'source': source, 'requirements': REPAIRS,
                                 'advisory_policy': 'All installed packages remain inventoried; no exceptions.'},
                                sort_keys=True, indent=2) + '\n').encode('utf-8')
        replacements = {metadata_path: metadata, wheel_path: wheel}
        rows = []
        created = False
        try:
            with zipfile.ZipFile(destination, 'x', compression=zipfile.ZIP_DEFLATED) as output:
                created = True
                for info in original.infolist():
                    if info.filename == record:
                        continue
                    digest, size = hashlib.sha256(), 0
                    with output.open(copy.copy(info), 'w') as target:
                        if info.filename in replacements:
                            data = replacements[info.filename]
                            target.write(data)
                            digest.update(data)
                            size = len(data)
                        else:
                            with original.open(info) as handle:
                                while True:
                                    chunk = handle.read(1024 * 1024)
                                    if not chunk:
                                        break
                                    digest.update(chunk)
                                    size += len(chunk)
                                    target.write(chunk)
                    value = base64.urlsafe_b64encode(digest.digest()).rstrip(b'=').decode('ascii')
                    rows.append([info.filename, 'sha256=' + value, str(size)])
                info = zipfile.ZipInfo(provenance_path, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                output.writestr(info, provenance)
                digest = base64.urlsafe_b64encode(hashlib.sha256(provenance).digest()).rstrip(b'=').decode('ascii')
                rows.append([provenance_path, 'sha256=' + digest, str(len(provenance))])
                rows.append([record, '', ''])
                buffer = io.StringIO(newline='')
                csv.writer(buffer, lineterminator='\n').writerows(rows)
                info = zipfile.ZipInfo(record, date_time=(1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                output.writestr(info, buffer.getvalue().encode('utf-8'))
        except BaseException:
            if created:
                Path(destination).unlink(missing_ok=True)
            raise


def build(destination, target=None):
    if target is None:
        target = {('Linux', 'x86_64'): 'linux-x86_64', ('Darwin', 'arm64'): 'macos-arm64'}.get((platform.system(), platform.machine()))
    if target not in SOURCES:
        raise ValueError('This reviewed wheel repair supports Linux x86-64 and macOS arm64.')
    source = SOURCES[target]
    filename = source['url'].rsplit('/', 1)[1]
    name, version, tags = filename.split('-', 2)
    output = Path(destination) / f'{name}-{version}-{BUILD}-{tags}'
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix='vpad-semgrep-build-') as directory:
        upstream = Path(directory) / filename
        download(source, upstream)
        rebuild(upstream, output, source)
    print(f'Built Semgrep {VERSION}, wheel build {BUILD}: MCP 1.30.0; wcmatch 13.0.2.')
    return output


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('destination')
    parser.add_argument('--platform', choices=SOURCES)
    args = parser.parse_args()
    build(args.destination, args.platform)
