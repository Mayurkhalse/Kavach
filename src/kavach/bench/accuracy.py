"""Deterministic ground-truth accuracy evaluator for graph edges."""

from __future__ import annotations

import shutil
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from kavach.bench.truth import ExpectedEdge, ExpectedEdgesDataset
from kavach.core.config import load_config
from kavach.core.scanner import run_scan
from kavach.graph.store import GraphStore

EVALUATED_RELATIONS = ("INVOKES", "GUARDED_BY", "READS", "WRITES")


@dataclass(frozen=True, order=True)
class SemanticEdge:
    relation: str
    src_kind: str
    src_name: str
    src_file: str
    dst_kind: str
    dst_name: str
    dst_file: str

    def to_dict(self) -> dict[str, str]:
        return {
            "relation": self.relation,
            "src_kind": self.src_kind,
            "src_name": self.src_name,
            "src_file": self.src_file,
            "dst_kind": self.dst_kind,
            "dst_name": self.dst_name,
            "dst_file": self.dst_file,
        }


class MetricCounts(BaseModel):
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0
    f1: float = 0.0
    duplicate_count: int = 0


class FixtureAccuracyResult(BaseModel):
    fixture: str
    overall: MetricCounts
    by_relation: dict[str, MetricCounts] = Field(default_factory=dict)
    missing_edges: list[dict[str, str]] = Field(default_factory=list)
    unexpected_edges: list[dict[str, str]] = Field(default_factory=list)
    duplicate_edges: list[dict[str, str]] = Field(default_factory=list)


class AccuracyEvaluation(BaseModel):
    by_fixture: dict[str, FixtureAccuracyResult]
    by_relation: dict[str, MetricCounts]
    aggregate: MetricCounts


def compute_metrics(tp: int, fp: int, fn: int, duplicate_count: int = 0) -> MetricCounts:
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    return MetricCounts(
        tp=tp,
        fp=fp,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        duplicate_count=duplicate_count,
    )


def normalize_expected_edge(edge: ExpectedEdge) -> SemanticEdge:
    return SemanticEdge(
        relation=edge.relation,
        src_kind=edge.src_kind,
        src_name=edge.src_name,
        src_file=edge.src_file or "",
        dst_kind=edge.dst_kind,
        dst_name=edge.dst_name,
        dst_file=edge.dst_file or "",
    )


def extract_predicted_edges(store: GraphStore) -> list[SemanticEdge]:
    """Read predicted edges from GraphStore and normalize into SemanticEdge tuples."""
    nodes = {n.id: n for n in store.get_all_nodes()}
    out: list[SemanticEdge] = []
    for e in store.get_all_edges():
        if e.kind.value not in EVALUATED_RELATIONS:
            continue
        src = nodes.get(e.src)
        dst = nodes.get(e.dst)
        if src is None or dst is None:
            continue
        out.append(
            SemanticEdge(
                relation=e.kind.value,
                src_kind=src.kind.value,
                src_name=src.name,
                src_file=src.file or "",
                dst_kind=dst.kind.value,
                dst_name=dst.name,
                dst_file=dst.file or "",
            )
        )
    return sorted(out)


def evaluate_edge_sets(
    fixture: str,
    expected: list[SemanticEdge],
    predicted: list[SemanticEdge],
) -> FixtureAccuracyResult:
    """Compare expected vs predicted semantic edges for a single fixture."""
    exp_set = set(expected)
    pred_counts = Counter(predicted)
    pred_set = set(pred_counts.keys())

    duplicates = sorted(edge for edge, cnt in pred_counts.items() if cnt > 1)
    tp_set = exp_set & pred_set
    fp_set = pred_set - exp_set
    fn_set = exp_set - pred_set

    by_rel: dict[str, MetricCounts] = {}
    for rel in EVALUATED_RELATIONS:
        r_exp = {e for e in exp_set if e.relation == rel}
        r_pred = {e for e in pred_set if e.relation == rel}
        r_dups = sum(cnt - 1 for e, cnt in pred_counts.items() if e.relation == rel and cnt > 1)
        by_rel[rel] = compute_metrics(
            tp=len(r_exp & r_pred),
            fp=len(r_pred - r_exp),
            fn=len(r_exp - r_pred),
            duplicate_count=r_dups,
        )

    total_dups = sum(cnt - 1 for cnt in pred_counts.values() if cnt > 1)
    overall = compute_metrics(
        tp=len(tp_set),
        fp=len(fp_set),
        fn=len(fn_set),
        duplicate_count=total_dups,
    )

    return FixtureAccuracyResult(
        fixture=fixture,
        overall=overall,
        by_relation=by_rel,
        missing_edges=[e.to_dict() for e in sorted(fn_set)],
        unexpected_edges=[e.to_dict() for e in sorted(fp_set)],
        duplicate_edges=[e.to_dict() for e in duplicates],
    )


def evaluate_fixtures(
    fixtures_root: Path,
    dataset: ExpectedEdgesDataset,
    *,
    fixture_names: list[str] | None = None,
) -> AccuracyEvaluation:
    """Scan each fixture in an isolated temp dir and evaluate against ground-truth edges."""
    names = sorted(fixture_names or sorted({e.fixture for e in dataset.edges}))
    by_fixture: dict[str, FixtureAccuracyResult] = {}

    for fname in names:
        src_dir = fixtures_root / fname
        if not src_dir.is_dir():
            raise FileNotFoundError(f"Fixture directory not found: {src_dir}")

        expected = [
            normalize_expected_edge(e)
            for e in dataset.edges
            if e.fixture == fname
        ]
        with tempfile.TemporaryDirectory(prefix=f"kavach-acc-{fname}-") as tmp:
            work_dir = Path(tmp) / fname
            shutil.copytree(src_dir, work_dir)
            cfg = load_config(work_dir)
            run_scan(work_dir, cfg, incremental=False)
            with GraphStore(work_dir / ".kavach" / "graph.sqlite") as store:
                predicted = extract_predicted_edges(store)

        by_fixture[fname] = evaluate_edge_sets(fname, expected, predicted)

    by_relation: dict[str, MetricCounts] = {}
    for rel in EVALUATED_RELATIONS:
        tp = sum(r.by_relation[rel].tp for r in by_fixture.values())
        fp = sum(r.by_relation[rel].fp for r in by_fixture.values())
        fn = sum(r.by_relation[rel].fn for r in by_fixture.values())
        dups = sum(r.by_relation[rel].duplicate_count for r in by_fixture.values())
        by_relation[rel] = compute_metrics(tp, fp, fn, duplicate_count=dups)

    agg_tp = sum(r.overall.tp for r in by_fixture.values())
    agg_fp = sum(r.overall.fp for r in by_fixture.values())
    agg_fn = sum(r.overall.fn for r in by_fixture.values())
    agg_dups = sum(r.overall.duplicate_count for r in by_fixture.values())
    aggregate = compute_metrics(agg_tp, agg_fp, agg_fn, duplicate_count=agg_dups)

    return AccuracyEvaluation(
        by_fixture=by_fixture,
        by_relation=by_relation,
        aggregate=aggregate,
    )


def summarize_evaluation_dict(ev: AccuracyEvaluation) -> dict[str, Any]:
    return ev.model_dump()
