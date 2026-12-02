"""URL canonicalisation and segment-trie route matching."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

_PARAM_COLON = re.compile(r"^:([A-Za-z_][A-Za-z0-9_]*)$")
_PARAM_BRACE = re.compile(r"^\{([^}:*]+)(?::([^}]+))?\}$")
_PARAM_FLASK = re.compile(r"^<(?:[^:>]+:)?([^>]+)>$")
_PARAM_NEXT_OPT_CATCHALL = re.compile(r"^\[\[\.\.\.([^\]]+)\]\]$")
_PARAM_NEXT_CATCHALL = re.compile(r"^\[\.\.\.([^\]]+)\]$")
_PARAM_NEXT = re.compile(r"^\[([^\]]+)\]$")
_PARAM_TEMPLATE = re.compile(r"^\$\{([^}]+)\}$")


def canonicalise_segment(seg: str) -> tuple[str, str | None]:
    """Canonicalise a single path segment; return (canonical_seg, param_name_or_None)."""
    if not seg:
        return "", None
    if seg == "*":
        return "{**}", "wildcard"
    if m := _PARAM_NEXT_OPT_CATCHALL.match(seg):
        return "{**}", m.group(1)
    if m := _PARAM_NEXT_CATCHALL.match(seg):
        return "{**}", m.group(1)
    if m := _PARAM_BRACE.match(seg):
        name, typ = m.group(1), m.group(2)
        if typ == "path":
            return "{**}", name
        return "{}", name
    if m := _PARAM_COLON.match(seg):
        return "{}", m.group(1)
    if m := _PARAM_FLASK.match(seg):
        return "{}", m.group(1)
    if m := _PARAM_NEXT.match(seg):
        return "{}", m.group(1)
    if m := _PARAM_TEMPLATE.match(seg):
        return "{}", m.group(1)
    # Handle mixed literal+template inside a single segment e.g. user_${id}
    if "${" in seg or ":" in seg or "<" in seg or "[" in seg:
        return "{}", seg
    return seg, None


def canonicalise_path(raw_url: str) -> tuple[str, list[str], str | None]:
    """Canonicalise a URL or path string into (canonical_path, param_names, host)."""
    raw_url = raw_url.strip()
    host: str | None = None
    path_str = raw_url

    if "://" in raw_url and not raw_url.startswith("${"):
        parsed = urlparse(raw_url)
        host = parsed.netloc or None
        path_str = parsed.path or "/"
    else:
        # Strip query string and fragment
        path_str = path_str.split("?", 1)[0].split("#", 1)[0]

    segments = [s for s in path_str.split("/") if s != ""]
    canon_segs: list[str] = []
    params: list[str] = []
    for seg in segments:
        cseg, pname = canonicalise_segment(seg)
        canon_segs.append(cseg)
        if pname is not None:
            params.append(pname)

    canon = "/" + "/".join(canon_segs)
    if canon != "/" and canon.endswith("/"):
        canon = canon.rstrip("/")
    return canon, params, host


def canonicalise_parts(
    parts: list[dict[str, str]],
) -> tuple[str, list[str], str | None, bool]:
    """Canonicalise url_template parts ([{kind: lit|expr, value: ...}]).

    Returns (canonical_path, param_names, host, has_non_literal).
    """
    has_expr = any(p.get("kind") == "expr" for p in parts)
    buf: list[str] = []
    for idx, p in enumerate(parts):
        val = p.get("value", "")
        if p.get("kind") == "lit":
            buf.append(val)
        else:
            # If expr is at the very start (e.g. `${API_BASE}/users`), treat as base placeholder
            if idx == 0 and (len(parts) > 1 and parts[1].get("value", "").startswith("/")):
                continue
            buf.append("{" + (val if val.isidentifier() else "param") + "}")
    joined = "".join(buf) or "/"
    canon, params, host = canonicalise_path(joined)
    return canon, params, host, has_expr


@dataclass
class _TrieNode:
    children: dict[str, _TrieNode] = field(default_factory=dict)
    routes: list[dict[str, Any]] = field(default_factory=list)


class RouteTrie:
    """Segment trie keyed by (METHOD, segment) with `{}` and `{**}` wildcards."""

    def __init__(self) -> None:
        self._roots: dict[str, _TrieNode] = {}

    def insert(self, method: str, canonical_path: str, payload: dict[str, Any]) -> None:
        m = method.upper()
        root = self._roots.setdefault(m, _TrieNode())
        segs = [s for s in canonical_path.split("/") if s]
        cur = root
        for seg in segs:
            cur = cur.children.setdefault(seg, _TrieNode())
        cur.routes.append(payload)

    def match(self, method: str | None, canonical_path: str) -> list[dict[str, Any]]:
        """Return matching route payloads sorted by literal specificity (most literals first)."""
        segs = [s for s in canonical_path.split("/") if s]
        methods = [method.upper()] if method else list(self._roots.keys())
        matches: list[tuple[int, dict[str, Any]]] = []

        for m in methods:
            root = self._roots.get(m)
            if root is None:
                continue
            self._search(root, segs, 0, 0, matches)

        matches.sort(key=lambda x: x[0], reverse=True)
        return [item[1] for item in matches]

    def _search(
        self,
        node: _TrieNode,
        segs: list[str],
        idx: int,
        lit_score: int,
        out: list[tuple[int, dict[str, Any]]],
    ) -> None:
        if idx == len(segs):
            for r in node.routes:
                out.append((lit_score, r))
            if "{**}" in node.children:
                for r in node.children["{**}"].routes:
                    out.append((lit_score, r))
            return

        seg = segs[idx]
        if seg in node.children:
            self._search(node.children[seg], segs, idx + 1, lit_score + 2, out)
        if "{}" in node.children:
            self._search(node.children["{}"], segs, idx + 1, lit_score + 1, out)
        if "{**}" in node.children:
            for r in node.children["{**}"].routes:
                out.append((lit_score, r))
