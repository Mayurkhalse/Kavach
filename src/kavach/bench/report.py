"""Benchmark report builder and README §15.3 quality gate evaluator."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from pydantic import BaseModel, Field

from kavach import __version__
from kavach.audit.planner import next_tasks, plan_audit
from kavach.audit.validator import submit_task_result
from kavach.bench.accuracy import AccuracyEvaluation, evaluate_fixtures
from kavach.bench.security import SecurityEvaluation, evaluate_security_fixtures
from kavach.bench.truth import load_expected_edges, load_expected_findings
from kavach.core.config import load_config
from kavach.core.models import Evidence, NodeAssessment, TaskResult, Verdict
from kavach.core.scanner import run_scan

EVALUATOR_VERSION = "0.1.0"
BENCHMARK_SCHEMA_VERSION = "1.0.0"

THRESHOLDS = {
    "invokes_precision_min": 0.90,
    "invokes_recall_min": 0.75,
    "guarded_by_precision_min": 0.90,
    "seeded_vuln_recall_min": 0.90,
    "fabricated_evidence_rejection_min": 1.00,
}


class BenchmarkReport(BaseModel):
    benchmark_schema_version: str = BENCHMARK_SCHEMA_VERSION
    evaluator_version: str = EVALUATOR_VERSION
    kavach_version: str = __version__
    thresholds: dict[str, float] = Field(default_factory=lambda: dict(THRESHOLDS))
    accuracy: AccuracyEvaluation
    security: SecurityEvaluation
    fabricated_evidence_rejection_rate: float
    passed: bool
    failed_criteria: list[str] = Field(default_factory=list)


def _check_fabricated_evidence_rejection(fixtures_root: Path) -> float:
    """Verify the audit validator rejects 100% of fabricated evidence submissions."""
    vuln_dir = fixtures_root / "vuln_mini"
    with tempfile.TemporaryDirectory(prefix="kavach-ev-gate-") as tmp:
        repo = Path(tmp) / "vuln_mini"
        shutil.copytree(vuln_dir, repo)
        cfg = load_config(repo)
        run_scan(repo, cfg, incremental=False)
        plan = plan_audit(repo, cfg, profile="quick")
        tasks = next_tasks(repo, plan["run_id"], count=1)
        if not tasks:
            return 0.0
        task = tasks[0]
        bad_ev = Evidence(
            file="app.py",
            start_line=1,
            end_line=2,
            snippet_sha256="0" * 64,
            snippet="fabricated",
        )
        res = TaskResult(
            task_id=task.task_id,
            assessments=[
                NodeAssessment(
                    node_id=nid,
                    verdict=Verdict.FAIL,
                    rationale="fabricated",
                    evidence=[bad_ev],
                )
                for nid in task.scope["nodes"]
            ],
        )
        out = submit_task_result(repo, cfg, task.task_id, res)
        return 1.0 if out.get("accepted") is False else 0.0


def run_benchmark(
    *,
    fixtures_root: Path,
    truth_dir: Path | None = None,
) -> BenchmarkReport:
    tdir = truth_dir or (fixtures_root / "truth")
    edges_ds = load_expected_edges(tdir / "expected_edges.yaml")
    findings_ds = load_expected_findings(tdir / "expected_findings.yaml")

    acc = evaluate_fixtures(fixtures_root, edges_ds)
    sec = evaluate_security_fixtures(fixtures_root, findings_ds)
    fab_rate = _check_fabricated_evidence_rejection(fixtures_root)

    failed: list[str] = []
    inv = acc.by_relation["INVOKES"]
    grd = acc.by_relation["GUARDED_BY"]

    if inv.precision < THRESHOLDS["invokes_precision_min"]:
        failed.append(
            f"INVOKES precision {inv.precision:.4f} < {THRESHOLDS['invokes_precision_min']:.2f}"
        )
    if inv.recall < THRESHOLDS["invokes_recall_min"]:
        failed.append(
            f"INVOKES recall {inv.recall:.4f} < {THRESHOLDS['invokes_recall_min']:.2f}"
        )
    if grd.precision < THRESHOLDS["guarded_by_precision_min"]:
        failed.append(
            f"GUARDED_BY precision {grd.precision:.4f} < {THRESHOLDS['guarded_by_precision_min']:.2f}"
        )
    if sec.aggregate.recall < THRESHOLDS["seeded_vuln_recall_min"]:
        failed.append(
            f"Seeded vulnerability recall {sec.aggregate.recall:.4f} < {THRESHOLDS['seeded_vuln_recall_min']:.2f}"
        )
    if fab_rate < THRESHOLDS["fabricated_evidence_rejection_min"]:
        failed.append(
            f"Fabricated evidence rejection {fab_rate:.4f} < {THRESHOLDS['fabricated_evidence_rejection_min']:.2f}"
        )

    return BenchmarkReport(
        accuracy=acc,
        security=sec,
        fabricated_evidence_rejection_rate=fab_rate,
        passed=len(failed) == 0,
        failed_criteria=failed,
    )


def render_benchmark_json(report: BenchmarkReport) -> str:
    return json.dumps(report.model_dump(), indent=2, sort_keys=True)


def render_benchmark_markdown(report: BenchmarkReport) -> str:
    lines = [
        "# Kavach Ground-Truth Accuracy Benchmark Report",
        "",
        f"- **Evaluator Version:** `{report.evaluator_version}`",
        f"- **Schema Version:** `{report.benchmark_schema_version}`",
        f"- **Kavach Version:** `{report.kavach_version}`",
        f"- **Gate Status:** {'PASS' if report.passed else 'FAIL'}",
        f"- **Fabricated Evidence Rejection:** `{report.fabricated_evidence_rejection_rate * 100:.1f}%`",
        "",
        "## Aggregate Edge Accuracy",
        "",
        "| Relation | TP | FP | FN | Precision | Recall | F1 | Duplicates |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for rel, m in report.accuracy.by_relation.items():
        lines.append(
            f"| `{rel}` | {m.tp} | {m.fp} | {m.fn} | {m.precision:.4f} | {m.recall:.4f} | {m.f1:.4f} | {m.duplicate_count} |"
        )
    agg = report.accuracy.aggregate
    lines.append(
        f"| **Aggregate** | {agg.tp} | {agg.fp} | {agg.fn} | {agg.precision:.4f} | {agg.recall:.4f} | {agg.f1:.4f} | {agg.duplicate_count} |"
    )

    lines.extend([
        "",
        "## Per-Fixture Edge Accuracy",
        "",
        "| Fixture | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ])
    for fname, fres in sorted(report.accuracy.by_fixture.items()):
        m = fres.overall
        lines.append(
            f"| `{fname}` | {m.tp} | {m.fp} | {m.fn} | {m.precision:.4f} | {m.recall:.4f} | {m.f1:.4f} |"
        )

    lines.extend([
        "",
        "## Security Detection Results",
        "",
        "| Fixture | TP | FP | FN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ])
    for fname, sres in sorted(report.security.by_fixture.items()):
        m = sres.metrics
        lines.append(
            f"| `{fname}` | {m.tp} | {m.fp} | {m.fn} | {m.precision:.4f} | {m.recall:.4f} | {m.f1:.4f} |"
        )
    sagg = report.security.aggregate
    lines.append(
        f"| **Aggregate** | {sagg.tp} | {sagg.fp} | {sagg.fn} | {sagg.precision:.4f} | {sagg.recall:.4f} | {sagg.f1:.4f} |"
    )

    lines.extend(["", "## Failed Acceptance Criteria", ""])
    if not report.failed_criteria:
        lines.append("_None — all quality gates passed._")
    else:
        for item in report.failed_criteria:
            lines.append(f"- {item}")

    return "\n".join(lines) + "\n"
