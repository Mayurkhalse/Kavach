"""Tree-sitter parser setup and AST helpers for JS/TS/JSX/TSX."""

from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache

import tree_sitter_javascript as ts_js
import tree_sitter_typescript as ts_ts
from tree_sitter import Language, Node, Parser


@lru_cache(maxsize=4)
def get_language(lang: str) -> Language:
    if lang in ("js", "jsx"):
        return Language(ts_js.language())
    if lang == "ts":
        return Language(ts_ts.language_typescript())
    if lang == "tsx":
        return Language(ts_ts.language_tsx())
    raise ValueError(f"Unsupported JS/TS language: {lang}")


def parse_js_ts(source: bytes, lang: str) -> Node:
    """Parse JS/TS/JSX/TSX bytes into a tree-sitter root Node."""
    parser = Parser(get_language(lang))
    tree = parser.parse(source)
    return tree.root_node


def walk_nodes(root: Node) -> Iterator[Node]:
    """Depth-first pre-order traversal of tree-sitter nodes."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        for child in reversed(node.children):
            stack.append(child)


def node_text(node: Node, source: bytes) -> str:
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def line_span(node: Node) -> tuple[int, int]:
    """Return 1-based inclusive (start_line, end_line)."""
    return node.start_point[0] + 1, node.end_point[0] + 1


def unquote(text: str) -> str:
    if len(text) >= 2 and text[0] in ("'", '"', "`") and text[-1] == text[0]:
        return text[1:-1]
    return text
