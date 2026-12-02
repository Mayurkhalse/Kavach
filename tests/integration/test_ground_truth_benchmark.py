"""Integration test: ground-truth accuracy & security benchmark meets README §15.3 gates."""

from __future__ import annotations

from pathlib import Path

from kavach.bench.report import run_benchmark


def test_ground_truth_benchmark_passes_all_gates() -> None:
    fixtures_root = Path(__file__).resolve().parents[1] / "fixtures"
    report = run_benchmark(fixtures_root=fixtures_root)
    assert report.passed, f"Benchmark failed gates: {report.failed_criteria}"
    assert report.accuracy.by_relation["INVOKES"].precision >= 0.90
    assert report.accuracy.by_relation["INVOKES"].recall >= 0.75
    assert report.accuracy.by_relation["GUARDED_BY"].precision >= 0.90
    assert report.security.aggregate.recall >= 0.90
    assert report.fabricated_evidence_rejection_rate == 1.0
