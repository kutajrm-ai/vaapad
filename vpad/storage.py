"""Private, exclusive artifact writes shared by CLI and workflow sessions."""

import os
from pathlib import Path


def write_private(path, text):
    requested = Path(path).absolute()
    path = requested.parent.resolve() / requested.name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        handle.write(text)
