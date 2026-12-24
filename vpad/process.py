"""Bounded scanner processes. Never expose raw child output to a terminal."""

import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

MAX_OUTPUT = 8_000_000


@dataclass
class Execution:
    status: str
    code: int | None = None
    output: bytes = field(default=b"", repr=False)


def environment(home, network=False, project=None):
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP"}
    if network:
        allowed |= {"HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
                    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE"}
    env = {key: value for key, value in os.environ.items() if key in allowed}
    if project is not None:
        paths = []
        for value in env.get('PATH', os.defpath).split(os.pathsep):
            candidate = Path(value)
            if candidate.is_absolute():
                resolved = candidate.resolve()
                if resolved != project and project not in resolved.parents:
                    paths.append(str(resolved))
        env['PATH'] = os.pathsep.join(paths)
    env.update(HOME=str(home), USERPROFILE=str(home), XDG_CONFIG_HOME=str(home),
               XDG_CACHE_HOME=str(home), SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0",
               SEMGREP_SETTINGS_FILE=str(home / "semgrep-settings.yml"),
               GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0", GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="core.fsmonitor",
               GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="core.hooksPath",
               GIT_CONFIG_VALUE_1=str(home / "no-hooks"), NO_COLOR="1")
    return env


def _kill(process):
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            # A scan must not leave tool children running after its deadline.
            taskkill = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "taskkill.exe")
            subprocess.run([taskkill, "/F", "/T", "/PID", str(process.pid)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2, check=False)
    except (OSError, subprocess.TimeoutExpired):
        process.kill()


def run(argv, cwd, env, timeout=60, max_output=MAX_OUTPUT):
    """Fixed argv only: no shell, stdin, inherited tokens, stderr or unlimited capture."""
    if not 0 < timeout <= 600 or not 0 < max_output <= MAX_OUTPUT:
        raise ValueError("Invalid process budget.")
    try:
        process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   start_new_session=(os.name == "posix"), bufsize=0)
    except OSError:
        return Execution("error")
    chunks = bytearray()
    exceeded = threading.Event()

    def read():
        try:
            while True:
                data = os.read(process.stdout.fileno(), 65536)
                if not data:
                    return
                remaining = max_output - len(chunks)
                chunks.extend(data[:remaining])
                if len(data) > remaining:
                    exceeded.set()
                    return
        except OSError:
            return

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    deadline = time.monotonic() + timeout
    status = "completed"
    try:
        while process.poll() is None or reader.is_alive():
            if exceeded.is_set():
                status = "output_limit"
                break
            if time.monotonic() >= deadline:
                status = "timeout"
                break
            reader.join(timeout=min(0.02, max(0, deadline - time.monotonic())))
        if exceeded.is_set():
            status = "output_limit"
    except BaseException:
        _kill(process)
        process.wait(timeout=3)
        raise
    finally:
        if status != "completed":
            _kill(process)
        process.wait(timeout=3)
        reader.join(timeout=1)
        process.stdout.close()
    return Execution(status, process.returncode, bytes(chunks) if status == "completed" else b"")
