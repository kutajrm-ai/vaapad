"""Validate repaired installed metadata, SDK compatibility and pip consistency."""

import importlib
import importlib.metadata
import json
import subprocess
import sys


def verify():
    expected = {'semgrep': '1.190.0', 'mcp': '1.30.0', 'wcmatch': '13.0.2'}
    for name, version in expected.items():
        if importlib.metadata.version(name) != version:
            raise ValueError('The reviewed scanner dependency version is not installed.')
    distribution = importlib.metadata.distribution('semgrep')
    raw = distribution.read_text('VAAPAD_DEPENDENCY_REPAIR.json')
    if raw is None:
        raise ValueError('Scanner repair provenance is missing.')
    provenance = json.loads(raw)
    if provenance.get('build') != '1vpad1' or provenance.get('requirements') != {
        'mcp==1.29.0': 'mcp==1.30.0', 'wcmatch~=8.3': 'wcmatch==13.0.2'
    }:
        raise ValueError('Unexpected scanner dependency repair.')
    requirements = distribution.requires or []
    if 'mcp==1.30.0' not in requirements or 'wcmatch==13.0.2' not in requirements:
        raise ValueError('Installed dependency requirements were not repaired.')
    # Exercise the SDK import paths used by Semgrep without starting an MCP server.
    importlib.import_module('semgrep.mcp.server')
    subprocess.run([sys.executable, '-m', 'pip', 'check'], check=True, timeout=60)
    print('Verified repaired metadata, MCP module compatibility and pip dependency consistency.')


if __name__ == '__main__':
    verify()
