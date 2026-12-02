"""Unit tests for ground-truth schema, accuracy evaluator, security matcher, and reporting."""

from __future__ import annotations

from pathlib import Path

import pytest

from kavach.bench.accuracy import (
    SemanticEdge,
    compute_metrics,
    evaluate_edge_sets,
)
from kavach.bench.report import render_benchmark_json, render_benchmark_markdown, run_benchmark
from kavach.bench.security import PredictedCandidate, matches_expected_finding
from kavach.bench.truth import ExpectedFinding, load_expected_edges, load_expected_findings
from kavach.core.errors import ConfigError


def _edge(
    rel: str = "INVOKES",
    src_name: str = "GET /a",
    dst_name: str = "GET /a",
) -> SemanticEdge:
    return SemanticEdge(
        relation=rel,
        src_kind="ApiCall",
        src_name=src_name,
        src_file="ui.tsx",
        dst_kind="Endpoint",
        dst_name=dst_name,
        dst_file="api.ts",
    )


def test_truth_schema_loads_valid_datasets() -> None:
    truth_dir = Path(__file__).resolve().parents[1] / "fixtures" / "truth"
    edges_ds = load_expected_edges(truth_dir / "expected_edges.yaml")
    findings_ds = load_expected_findings(truth_dir / "expected_findings.yaml")
    assert edges_ds.schema_version == "1.0.0"
    assert len(edges_ds.edges) >= 10
    assert findings_ds.schema_version == "1.0.0"
    assert len(findings_ds.findings) >= 5


def test_malformed_truth_datasets_rejected(tmp_path: Path) -> None:
    bad_edges = tmp_path / "bad_edges.yaml"
    bad_edges.write_text('schema_version: "1.0.0"\nedges:\n  - fixture: x\n    unknown_key: 1\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_expected_edges(bad_edges)

    bad_findings = tmp_path / "bad_findings.yaml"
    bad_findings.write_text('schema_version: "2.0.0"\nfindings: []\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_expected_findings(bad_findings)

    with pytest.raises(ConfigError):
        load_expected_edges(tmp_path / "missing.yaml")


def test_edge_matching_missing_unexpected_and_duplicates() -> None:
    e1 = _edge("INVOKES", "GET /a", "GET /a")
    e2 = _edge("INVOKES", "POST /b", "POST /b")
    e3 = _edge("INVOKES", "DELETE /c", "DELETE /c")

    # e1 matched, e2 missing (FN), e3 unexpected (FP), e1 duplicated
    res = evaluate_edge_sets("fx", expected=[e1, e2], predicted=[e1, e1, e3])
    assert res.overall.tp == 1
    assert res.overall.fp == 1
    assert res.overall.fn == 1
    assert res.overall.precision == 0.5
    assert res.overall.recall == 0.5
    assert res.overall.f1 == 0.5
    assert res.overall.duplicate_count == 1
    assert len(res.missing_edges) == 1
    assert len(res.unexpected_edges) == 1
    assert len(res.duplicate_edges) == 1


def test_empty_graph_and_zero_denominator_metrics() -> None:
    m_empty = compute_metrics(0, 0, 0)
    assert m_empty.precision == 0.0
    assert m_empty.recall == 0.0
    assert m_empty.f1 == 0.0

    e1 = _edge("GUARDED_BY", "GET /a", "auth")
    res = evaluate_edge_sets("empty_fx", expected=[e1], predicted=[])
    assert res.overall.tp == 0
    assert res.overall.fn == 1
    assert res.overall.precision == 0.0
    assert res.overall.recall == 0.0


def test_finding_matching_strict_per_check_and_location() -> None:
    exp = ExpectedFinding(
        fixture="vuln_mini",
        check_id="KV-INJ-001",
        category="injection",
        severity="high",
        file="app.py",
        start_line=29,
        end_line=29,
        description="SQLi",
    )
    # Different check_id must NOT match even on exact same file/line
    wrong_check = PredictedCandidate(check_id="KV-DATA-001", file="app.py", start_line=29, end_line=29)
    assert matches_expected_finding(exp, wrong_check) is False

    # Wrong line must NOT match
    wrong_line = PredictedCandidate(check_id="KV-INJ-001", file="app.py", start_line=10, end_line=12)
    assert matches_expected_finding(exp, wrong_line) is False

    # Exact match
    good = PredictedCandidate(check_id="KV-INJ-001", file="app.py", start_line=29, end_line=29)
    assert matches_expected_finding(exp, good) is True


def test_deterministic_benchmark_reports() -> None:
    fixtures_root = Path(__file__).resolve().parents[1] / "fixtures"
    r1 = run_benchmark(fixtures_root=fixtures_root)
    r2 = run_benchmark(fixtures_root=fixtures_root)
    assert render_benchmark_json(r1) == render_benchmark_json(r2)
    assert render_benchmark_markdown(r1) == render_benchmark_markdown(r2)
