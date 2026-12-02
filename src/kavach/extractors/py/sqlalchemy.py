"""SQLAlchemy model and query (ORM + raw SQL) extractor."""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from kavach.core.models import Fact, ProjectContext, SourceFile
from kavach.extractors.base import register_extractor
from kavach.parsing.pyast import (
    expr_to_name,
    get_call_name,
    get_str_constant,
    node_lines,
    parse_python,
)
from kavach.parsing.snippets import snippet_hash

_MODEL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


def _resolve_model_ref(node: ast.AST) -> str | None:
    """Resolve a SQLAlchemy model/table reference from a Name, Attribute, or identifier string literal."""
    name = expr_to_name(node)
    if name:
        return name
    raw = get_str_constant(node)
    if raw is not None:
        stripped = raw.strip()
        if _MODEL_IDENT_RE.match(stripped):
            return stripped
    return None


def _seg(lines: list[str], s: int, e: int) -> str:
    return "\n".join(lines[max(0, s - 1) : min(len(lines), e)])


class SQLAlchemyExtractor:
    id = "py.sqlalchemy"
    version = "0.1.1"
    languages = {"py"}

    def applies(self, file: SourceFile, ctx: ProjectContext) -> bool:
        return file.lang == "py"

    def extract(self, file: SourceFile, ctx: ProjectContext) -> Iterable[Fact]:
        source = file.abs_path.read_text(encoding="utf-8", errors="replace")
        tree = parse_python(source, file.relpath)
        if tree is None:
            return []
        lines = source.splitlines()
        facts: list[Fact] = []

        # Models
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                bases = [expr_to_name(b) for b in node.bases]
                if any(b in ("Base", "DeclarativeBase", "SQLModel") for b in bases):
                    table_name = node.name.lower()
                    for stmt in node.body:
                        if isinstance(stmt, ast.Assign):
                            for t in stmt.targets:
                                if isinstance(t, ast.Name) and t.id == "__tablename__":
                                    val = get_str_constant(stmt.value)
                                    if val:
                                        table_name = val
                    s, e = node_lines(node)
                    facts.append(
                        Fact(
                            kind="data.model_def",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={"name": node.name, "table": table_name, "fields": []},
                            snippet_sha256=snippet_hash(_seg(lines, s, e)),
                        )
                    )

        # Queries inside functions
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for call in ast.walk(fn):
                if not isinstance(call, ast.Call):
                    continue
                cname = get_call_name(call)
                s, e = node_lines(call)
                sha = snippet_hash(_seg(lines, s, e))
                if cname.endswith(".query") and call.args:
                    model_name = _resolve_model_ref(call.args[0])
                    if model_name:
                        facts.append(
                            Fact(
                                kind="data.query",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={
                                    "model_or_table": model_name,
                                    "op": "read",
                                    "is_raw": False,
                                    "uses_interpolation": False,
                                    "enclosing_symbol": fn.name,
                                },
                                snippet_sha256=sha,
                            )
                        )
                elif cname.endswith(".add") or cname.endswith(".commit") or cname.endswith(".delete"):
                    if call.args:
                        model_name = _resolve_model_ref(call.args[0])
                        facts.append(
                            Fact(
                                kind="data.query",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={
                                    "model_or_table": model_name or "db",
                                    "op": "write",
                                    "is_raw": False,
                                    "uses_interpolation": False,
                                    "enclosing_symbol": fn.name,
                                },
                                snippet_sha256=sha,
                            )
                        )
                elif cname.endswith(".execute") and call.args:
                    arg0 = call.args[0]
                    seg = _seg(lines, s, e)
                    uses_interp = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or (
                        isinstance(arg0, ast.Call)
                        and get_call_name(arg0) == "text"
                        and bool(arg0.args)
                        and isinstance(arg0.args[0], (ast.JoinedStr, ast.BinOp))
                    )
                    op = "read" if "SELECT" in seg.upper() else "write"
                    facts.append(
                        Fact(
                            kind="data.query",
                            file=file.relpath,
                            start_line=s,
                            end_line=e,
                            data={
                                "model_or_table": "sql_db",
                                "op": op,
                                "is_raw": True,
                                "uses_interpolation": uses_interp,
                                "enclosing_symbol": fn.name,
                            },
                            snippet_sha256=sha,
                        )
                    )
                    if uses_interp:
                        facts.append(
                            Fact(
                                kind="sec.signal",
                                file=file.relpath,
                                start_line=s,
                                end_line=e,
                                data={"kind": "raw_sql_interpolation", "enclosing_symbol": fn.name},
                                snippet_sha256=sha,
                            )
                        )

        return facts


register_extractor(SQLAlchemyExtractor())
