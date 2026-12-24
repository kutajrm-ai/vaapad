"""Bounded, read-only heuristic checks. A hit is a lead, never a verdict."""

import os
import re
import shutil
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .catalog import controls

EXCLUDED = {".git", ".vpad", ".venv", "venv", "node_modules", "vendor", "dist",
            "build", ".next", "coverage", "__pycache__", ".pytest_cache"}
SOURCE = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php",
          ".rb", ".go", ".java", ".kt", ".swift", ".dart", ".html", ".vue",
          ".svelte", ".sql", ".conf", ".ini", ".yaml", ".yml", ".json", ".css", ".scss"}
MAX_FILE = 1_000_000
MAX_TOTAL = 25_000_000
MAX_FILES = 10_000
MAX_FINDINGS = 2_000

# No matching source excerpt is ever included in a report.
RULES = [
    ("SECRET-PRIVATE-KEY", "security", "SECURITY-01", "critical", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key marker", "Remove from source, investigate exposure and rotate if compromised."),
    ("SECRET-PROVIDER", "security", "SECURITY-01", "high", r"(?:\bAKIA[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bsk_live_[A-Za-z0-9]{16,})", "Potential provider secret", "Confirm credential type and exposure without copying its value; rotate confirmed leaked credentials."),
    ("PUBLIC-SECRET", "security", "SECURITY-01", "high", r"(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|DATABASE_URL)", "Sensitive public environment name", "Check the built client bundle and move privileged values to server-only configuration."),
    ("BROWSER-TOKEN", "security", "SECURITY-05", "high", r"(?:localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*['\"](?:token|access_token|refresh_token|jwt|authToken)['\"]", "Browser token storage", "Review the threat model and move web sessions to appropriately protected cookies with CSRF defenses."),
    ("DEBUG-FLAG", "security", "SECURITY-18", "high", r"\b(?:DEBUG|debug)\s*[:=]\s*(?:True|true|1)\b", "Enabled debug flag", "Check deployment applicability and disable public debug behavior in production."),
    ("CORS-WILDCARD", "security", "SECURITY-16", "medium", r"(?:Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*|origin\s*:\s*['\"]\*)", "Wildcard CORS policy", "Determine whether public access is intentional; use an explicit allowlist for private/credentialed APIs."),
    ("RAW-HTML", "security", "SECURITY-10", "medium", r"dangerouslySetInnerHTML|\.innerHTML\s*=|\bv-html\s*=", "Raw HTML rendering sink", "Trace input provenance and verify contextual encoding or maintained HTML sanitization."),
    ("SECRET-LOG", "security", "SECURITY-19", "high", r"(?:console\.(?:log|debug|error)|print|logger\.(?:info|debug|error))\s*\([^\n]*(?:password|access_token|refresh_token|authorization)\b", "Potential sensitive logging", "Inspect the actual data flow and ensure secrets and sensitive request data are redacted."),
    ("TLS-VERIFY-OFF", "security", "SECURITY-15", "high", r"(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)", "TLS verification disabled", "Restore certificate verification and configure the trusted CA correctly."),
    ("RLS-DISABLED", "database", "DATABASE-01", "high", r"\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b", "RLS disable statement", "Inspect migration direction, effective roles, policies and tenant-isolation tests."),
    ("DIRECTORY-INDEX", "infrastructure", "INFRASTRUCTURE-07", "medium", r"\bautoindex\s+on\b|Options\s+\+Indexes", "Directory listing enabled", "Disable listing in the deployed web server and verify with a request."),
    ("FOCUS-REMOVED", "ux", "UX-02", "medium", r"\boutline\s*:\s*(?:none|0)\s*[;}]", "Focus outline removed", "Verify an equally visible replacement focus indicator in all interaction states."),
    ("SQL-INTERPOLATION", "security", "SECURITY-09", "high", r"\b(?:SELECT|UPDATE|DELETE|INSERT)\b[^\n]*(?:\$\{|\{[A-Za-z_][A-Za-z0-9_.]*\})", "Potential SQL string interpolation", "Trace input into query execution and bind values with the database driver's parameters."),
]
COMPILED = [(rule, re.compile(rule[4], re.IGNORECASE)) for rule in RULES]


def _commit(root):
    try:
        found = shutil.which('git')
        if not found or root == Path(found).resolve() or root in Path(found).resolve().parents:
            return None
        result = subprocess.run([str(Path(found).resolve()), "-C", str(root), "rev-parse", "HEAD"],
                                capture_output=True, timeout=5, check=False)
        value = result.stdout.decode("ascii", errors="ignore").strip()
        return value if re.fullmatch(r"[0-9a-f]{40,64}", value) else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def scan(project, domains=None):
    root = Path(project).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Project must be a directory.")
    selected = set(domains or {c["domain"] for c in controls()})
    unknown = selected - {c["domain"] for c in controls()}
    if unknown:
        raise ValueError("Unknown domains: " + ", ".join(sorted(unknown)))
    findings, skipped = [], []
    scanned = total = considered = 0
    truncated = False
    for directory, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED and not Path(directory, d).is_symlink())
        for name in sorted(names):
            considered += 1
            if considered > MAX_FILES or total >= MAX_TOTAL or len(findings) >= MAX_FINDINGS:
                truncated = True
                break
            path = Path(directory, name)
            if path.is_symlink():
                skipped.append({"path": path.relative_to(root).as_posix(), "reason": "symlink"})
                continue
            relative = path.relative_to(root).as_posix()
            if name.startswith(".env") and name != ".env.example":
                # Do not read environment files, even to look for secrets.
                skipped.append({"path": relative, "reason": "sensitive environment file not read"})
                if "security" in selected:
                    findings.append(_finding("ENV-PRESENT", "SECURITY-20", "medium", relative, 1,
                                             "Environment file present locally; exposure unverified",
                                             "Check Git tracking and web-root exclusion. Local presence alone is not a vulnerability."))
                continue
            supported = path.suffix.lower() in SOURCE or name in {"Dockerfile", ".htaccess"}
            sensitive_key = path.suffix.lower() in {".pem", ".key"}
            if not supported and not sensitive_key:
                continue
            try:
                metadata = path.stat()
                if not stat.S_ISREG(metadata.st_mode):
                    skipped.append({"path": relative, "reason": "not a regular file"})
                    continue
                if metadata.st_size > MAX_FILE:
                    skipped.append({"path": relative, "reason": "file size limit"})
                    continue
                # Bound the read even if a file grows after stat.
                fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
                with os.fdopen(fd, "rb") as handle:
                    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                        skipped.append({"path": relative, "reason": "not a regular file"})
                        continue
                    raw = handle.read(min(MAX_FILE, MAX_TOTAL - total) + 1)
                if len(raw) > min(MAX_FILE, MAX_TOTAL - total):
                    skipped.append({"path": relative, "reason": "read budget limit"})
                    continue
                total += len(raw)
                if b"\x00" in raw:
                    skipped.append({"path": relative, "reason": "binary content"})
                    continue
                content = raw.decode("utf-8")
            except (OSError, UnicodeError):
                skipped.append({"path": relative, "reason": "unreadable or non-UTF8"})
                continue
            scanned += 1
            for line_number, line in enumerate(content.splitlines(), 1):
                if len(findings) >= MAX_FINDINGS:
                    truncated = True
                    break
                for rule, pattern in COMPILED:
                    key, domain, control, severity, _, title, recommendation = rule
                    if domain in selected and pattern.search(line):
                        findings.append(_finding(key, control, severity, relative, line_number, title, recommendation))
                        if len(findings) >= MAX_FINDINGS:
                            break
        if truncated:
            break
    reviewed = []
    hit_controls = {f["control"] for f in findings}
    for c in controls():
        reviewed.append({"id": c["id"], "title": c["title"], "domain": c["domain"],
                         "status": "suspected" if c["id"] in hit_controls else "not_checked",
                         "evidence": "", "justification": "", "tests": [],
                         "in_scope": c["domain"] in selected})
    return {"schema_version": 1, "tool": f"VAAPAD {__version__}", "created_at": datetime.now(timezone.utc).isoformat(),
            "project": str(root), "commit": _commit(root), "kind": "local_heuristic_scan",
            "scope": {"domains": sorted(selected), "files_scanned": scanned, "bytes_read": total,
                      "files_considered": considered, "truncated": truncated, "skipped": skipped},
            "limitations": ["Heuristic leads only; findings require manual confirmation.",
                            "No runtime, Git history, dependency advisory, hosted database or infrastructure checks were performed.",
                            "Generated/vendor directories and unsupported files are excluded; symlinks are not followed.",
                            "No absence of a match is evidence of a secure control. Reports can contain sensitive paths."],
            "findings": findings, "controls": reviewed}


def _finding(rule, control, severity, path, line, title, recommendation):
    return {"id": f"{rule}:{path}:{line}", "rule": rule, "control": control,
            "severity": severity, "status": "suspected", "confidence": "heuristic",
            "path": path, "line": line, "title": title, "recommendation": recommendation,
            "evidence": "Source content withheld; inspect the referenced location locally.", "tests": []}
