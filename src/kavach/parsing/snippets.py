"""Snippet extraction, whitespace normalisation, hashing, and secret masking."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from kavach.core.models import Evidence

_SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*['\"][^'\"]{6,}['\"]"),
    re.compile(r"sk_live_[0-9a-zA-Z]{16,}"),
    re.compile(r"ghp_[0-9a-zA-Z]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


def normalise_whitespace(text: str) -> str:
    """Collapse whitespace runs for stable evidence hashing."""
    return " ".join(text.split())


def snippet_hash(text: str) -> str:
    """Compute SHA-256 of whitespace-normalised snippet text."""
    norm = normalise_whitespace(text)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def mask_secrets(text: str) -> str:
    """Mask secret-like substrings before storing or returning snippets."""
    masked = text
    for pat in _SECRET_PATTERNS:
        masked = pat.sub("***MASKED_SECRET***", masked)
    return masked


def looks_like_secret(text: str) -> bool:
    return any(pat.search(text) for pat in _SECRET_PATTERNS)


def extract_snippet(
    file_path: Path,
    start_line: int,
    end_line: int,
    *,
    max_chars: int = 400,
    mask: bool = True,
    store_snippet: bool = True,
) -> tuple[str, str | None]:
    """Read lines [start_line..end_line] (1-based inclusive) and return (sha256, snippet)."""
    raw_text = file_path.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()
    if start_line < 1 or end_line < start_line or start_line > len(lines):
        raise ValueError(f"Line range {start_line}-{end_line} out of bounds (1-{len(lines)})")
    clamped_end = min(end_line, len(lines))
    selected = "\n".join(lines[start_line - 1 : clamped_end])
    sha = snippet_hash(selected)
    if not store_snippet:
        return sha, None
    out = mask_secrets(selected) if mask else selected
    if len(out) > max_chars:
        out = out[: max_chars - 3] + "..."
    return sha, out


def make_evidence(
    repo_root: Path,
    relpath: str,
    start_line: int,
    end_line: int,
    *,
    max_chars: int = 400,
    mask: bool = True,
    store_snippet: bool = True,
) -> Evidence:
    """Build a verified Evidence object from a repo file."""
    abs_path = repo_root / relpath
    sha, snip = extract_snippet(
        abs_path,
        start_line,
        end_line,
        max_chars=max_chars,
        mask=mask,
        store_snippet=store_snippet,
    )
    return Evidence(
        file=relpath,
        start_line=start_line,
        end_line=end_line,
        snippet_sha256=sha,
        snippet=snip,
    )
