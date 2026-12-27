"""Deterministic clean-room IP firewall, strict CSP, and hygiene auditor.

Verifies that /home/cowboy/research/kildall-frontier contains:
  - Zero Digital Research proprietary copyright banners or extracted binaries
  - Zero U+2014 em dashes across source, UI, tests, and docs
  - Zero inline CSP violations (style=, <style>, on*=, external CDN URLs, <ellipse>)
  - Zero secret patterns (API keys, private keys, tokens)
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

FORBIDDEN_EXTS = {".imd", ".img", ".com", ".exe", ".286", ".386", ".l86", ".obj", ".spr", ".rsp", ".rsc", ".app"}
PROPRIETARY_MARKERS = (
    "proprietary to digital research inc.",
    "unauthorized copying, adaptation, distribution, use or",
    "copyright (c) 1985, digital research",
    "copyright (c) 1980 digital research",
)
SECRET_PATTERNS = (
    re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{30,}"),
    re.compile(r"sk-[A-Za-z0-9]{24,}"),
)
CDN_PATTERN = re.compile(r"https?://(?:cdn\.|unpkg\.com|cdnjs\.|fonts\.googleapis\.com|jsdelivr\.net)", re.I)
INLINE_ATTR_PATTERN = re.compile(r"""\s(?:style|on[a-z]+)\s*=""", re.I)
INLINE_STYLE_TAG = re.compile(r"<\s*style\b", re.I)
ELLIPSE_TAG = re.compile(r"<\s*ellipse\b", re.I)

TEXT_EXTS = {".py", ".js", ".html", ".css", ".md", ".toml", ".json", ".svg", ".txt", ".sh"}
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", ".venv"}


def audit_clean_room(repo_root: Path) -> dict[str, Any]:
    """Run deterministic clean-room IP, CSP, secret, and em-dash hygiene audit."""
    repo_root = repo_root.resolve()
    files_scanned = 0
    findings: list[dict[str, str]] = []

    for path in sorted(repo_root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        rel = str(path.relative_to(repo_root))
        ext = path.suffix.lower()
        files_scanned += 1

        if ext in FORBIDDEN_EXTS:
            findings.append({"kind": "FORBIDDEN_BINARY_EXT", "file": rel, "detail": f"extension {ext}"})
            continue

        if ext not in TEXT_EXTS:
            continue

        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            findings.append({"kind": "NON_UTF8_FILE", "file": rel, "detail": "binary or non-utf8 text"})
            continue

        # Skip self-definition literals inside cleanroom_audit.py for regex/marker patterns
        is_self = rel == "src/kildall_suite/cleanroom_audit.py"

        if "\u2014" in text:
            findings.append({"kind": "EM_DASH", "file": rel, "detail": f"count={text.count(chr(0x2014))}"})

        lower = text.lower()
        if not is_self:
            for marker in PROPRIETARY_MARKERS:
                if marker in lower:
                    findings.append({"kind": "PROPRIETARY_DRI_MARKER", "file": rel, "detail": marker})
            for pat in SECRET_PATTERNS:
                if pat.search(text):
                    findings.append({"kind": "SECRET_PATTERN", "file": rel, "detail": pat.pattern})

        if ext in {".html", ".svg"}:
            if CDN_PATTERN.search(text):
                findings.append({"kind": "EXTERNAL_CDN", "file": rel, "detail": "external CDN reference"})
            if INLINE_ATTR_PATTERN.search(text):
                findings.append({"kind": "CSP_INLINE_ATTR", "file": rel, "detail": "inline style= or on*= handler"})
            if INLINE_STYLE_TAG.search(text):
                findings.append({"kind": "CSP_STYLE_TAG", "file": rel, "detail": "inline <style> tag"})
            if ELLIPSE_TAG.search(text):
                findings.append({"kind": "SVG_ELLIPSE", "file": rel, "detail": "forbidden <ellipse> tag"})

    return {
        "repo_root": str(repo_root),
        "files_scanned": files_scanned,
        "clean": len(findings) == 0,
        "finding_count": len(findings),
        "findings": findings,
    }
