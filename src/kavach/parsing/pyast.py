"""Stdlib AST helpers for Python source files."""

from __future__ import annotations

import ast
from typing import Any


def parse_python(source: str, filename: str = "<unknown>") -> ast.Module | None:
    """Parse Python source into an AST Module, returning None on SyntaxError."""
    try:
        return ast.parse(source, filename=filename)
    except SyntaxError:
        return None


def get_call_name(node: ast.Call) -> str:
    """Return dotted name for a Call's func (e.g., 'app.get', 'Depends', 'db.execute')."""
    return expr_to_name(node.func)


def expr_to_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = expr_to_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    if isinstance(node, ast.Call):
        return expr_to_name(node.func)
    return ""


def get_str_constant(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def get_kwarg(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def extract_url_parts_py(node: ast.AST) -> list[dict[str, str]]:
    """Extract url_template parts from a Python string, f-string, or concatenation."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [{"kind": "lit", "value": node.value}]
    if isinstance(node, ast.JoinedStr):
        parts: list[dict[str, str]] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                parts.append({"kind": "lit", "value": val.value})
            elif isinstance(val, ast.FormattedValue):
                parts.append({"kind": "expr", "value": expr_to_name(val.value) or "expr"})
        return parts
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return extract_url_parts_py(node.left) + extract_url_parts_py(node.right)
    return [{"kind": "expr", "value": expr_to_name(node) or "expr"}]


def node_lines(node: ast.AST) -> tuple[int, int]:
    start = getattr(node, "lineno", 1) or 1
    end = getattr(node, "end_lineno", start) or start
    return int(start), int(end)


def get_keyword_dict(call: ast.Call) -> dict[str, Any]:
    return {kw.arg: kw.value for kw in call.keywords if kw.arg is not None}
