"""Regression tests for SQLAlchemy model reference resolution (WP-B)."""

from __future__ import annotations

from pathlib import Path

from kavach.core.models import ProjectContext, SourceFile
from kavach.extractors.py.sqlalchemy import SQLAlchemyExtractor


def _extract_from_code(tmp_path: Path, code: str) -> list[dict[str, object]]:
    f = tmp_path / "queries.py"
    f.write_text(code, encoding="utf-8")
    sf = SourceFile(relpath="queries.py", abs_path=f, lang="py", hash="abc", size=len(code))
    ctx = ProjectContext(repo_root=tmp_path, name="test")
    ext = SQLAlchemyExtractor()
    return [fact.data for fact in ext.extract(sf, ctx) if fact.kind == "data.query"]


def test_sqlalchemy_resolves_class_and_string_literal_models(tmp_path: Path) -> None:
    code = """
def get_items(db):
    a = db.query(User).all()
    b = db.query("Order").first()
    c = db.query("schema.Account").all()
    return a, b, c
"""
    queries = _extract_from_code(tmp_path, code)
    models = [q["model_or_table"] for q in queries]
    assert models == ["User", "Order", "schema.Account"]


def test_sqlalchemy_ignores_arbitrary_or_non_identifier_strings(tmp_path: Path) -> None:
    code = """
def bad_queries(db):
    db.query("").all()
    db.query("not a model!").all()
    db.query(123).all()
    db.query({"a": 1}).all()
"""
    queries = _extract_from_code(tmp_path, code)
    assert queries == []
