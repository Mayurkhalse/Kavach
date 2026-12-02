"""MCP path sandboxing and response size guards (§11.4 & §14)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from kavach.core.errors import PathGuardError


def safe_repo_path(repo_root: Path, user_path: str | None = None) -> Path:
    """Resolve `user_path` inside `repo_root`, rejecting traversal or escapes."""
    root = repo_root.resolve()
    if user_path is None or user_path == "" or user_path == ".":
        return root
    p = Path(user_path)
    if p.is_absolute():
        resolved = p.resolve()
    else:
        resolved = (root / p).resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PathGuardError(f"Path '{user_path}' escapes repository root") from exc
    return resolved


def cap_response(data: Any, max_chars: int = 20000) -> str:
    """Serialize `data` to JSON, truncating lists if needed to stay under `max_chars`."""
    raw = json.dumps(data, default=str)
    if len(raw) <= max_chars:
        return raw
    if isinstance(data, dict):
        trimmed = dict(data)
        trimmed["truncated"] = True
        for k, v in list(trimmed.items()):
            if isinstance(v, list) and len(v) > 5:
                trimmed[k] = v[:5]
                cand = json.dumps(trimmed, default=str)
                if len(cand) <= max_chars:
                    return cand
        return json.dumps(trimmed, default=str)[: max_chars - 3] + "..."
    return raw[: max_chars - 3] + "..."
