"""Deterministic security finding evaluation against seeded ground-truth vulnerabilities."""

from __future__ import annotations

import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, Field

from kavach.audit.catalog_loader import load_catalog
from kavach.audit.prechecks.engine import run_precheck
from kavach.bench.accuracy import MetricCounts, compute_metrics
from kavach.bench.truth import ExpectedFinding, ExpectedFindingsDataset
from kavach.core.config import load_config
from kavach.core.scanner import run_scan
from kavach.graph.store import GraphStore


@dataclass(frozen=True)
class PredictedCandidate:
    check_id: str
    file: str
    start_line: int
    end_line: int
    endpoint: str | None = None


class CheckSecurityResult(BaseModel):
    check_id: str
    tp: int = 0
    fp: int = 0
    fn: int = 0
    precision: float = 0.0
    recall: float = 0.0


class FixtureSecurityResult(BaseModel):
    fixture: str
    metrics: MetricCounts
    matched: list[str] = Field(default_factory=list)
    missed: list[str] = Field(default_factory=list)
    unexpected: list[str] = Field(default_factory=list)


class SecurityEvaluation(BaseModel):
    by_fixture: dict[str, FixtureSecurityResult]
    by_check: dict[str, CheckSecurityResult]
    aggregate: MetricCounts


def _extract_candidates_for_check(
    check_id: str,
    precheck_name: str | None,
    store: GraphStore,
) -> list[PredictedCandidate]:
    if not precheck_name:
        return []
    res = run_precheck(precheck_name, store)
    out: list[PredictedCandidate] = []
    for cand in res.get("candidates", []):
        if not isinstance(cand, dict):
            continue
        file = str(cand.get("file", ""))
        lines = cand.get("lines") or [1, 1]
        s_line = int(lines[0]) if len(lines) >= 1 and lines[0] is not None else 1
        e_line = int(lines[1]) if len(lines) >= 2 and lines[1] is not None else s_line
        ep_name = str(cand["name"]) if cand.get("name") else None
        # Filter input_to_sink_paths by check_id signal kind so SQLi/CmdExec/Eval don't cross-match
        sig = cand.get("signal")
        if precheck_name == "input_to_sink_paths" and isinstance(sig, dict):
            skind = sig.get("kind", "")
            if check_id == "KV-INJ-001" and skind != "raw_sql_interpolation":
                continue
            if check_id == "KV-INJ-002" and skind != "command_exec":
                continue
            if check_id == "KV-INJ-003" and skind != "eval_use":
                continue
        out.append(
            PredictedCandidate(
                check_id=check_id,
                file=file,
                start_line=s_line,
                end_line=e_line,
                endpoint=ep_name,
            )
        )
    return out


def matches_expected_finding(exp: ExpectedFinding, cand: PredictedCandidate) -> bool:
    """Strictly match a predicted candidate against an expected finding (never across checks)."""
    if exp.check_id != cand.check_id:
        return False
    if exp.endpoint and cand.endpoint:
        return exp.endpoint == cand.endpoint
    if exp.file != cand.file:
        return False
    return not (cand.end_line < exp.start_line or cand.start_line > exp.end_line)


def evaluate_security_fixtures(
    fixtures_root: Path,
    dataset: ExpectedFindingsDataset,
    *,
    fixture_names: list[str] | None = None,
) -> SecurityEvaluation:
    names = sorted(fixture_names or sorted({f.fixture for f in dataset.findings}))
    checks = {c.id: c for c in load_catalog()}
    relevant_check_ids = sorted({f.check_id for f in dataset.findings})

    by_fixture: dict[str, FixtureSecurityResult] = {}
    check_counts: dict[str, list[int]] = {cid: [0, 0, 0] for cid in relevant_check_ids}

    for fname in names:
        src_dir = fixtures_root / fname
        if not src_dir.is_dir():
            raise FileNotFoundError(f"Fixture directory not found: {src_dir}")

        expected = [f for f in dataset.findings if f.fixture == fname]
        predicted: list[PredictedCandidate] = []

        with tempfile.TemporaryDirectory(prefix=f"kavach-sec-{fname}-") as tmp:
            work_dir = Path(tmp) / fname
            shutil.copytree(src_dir, work_dir)
            cfg = load_config(work_dir)
            run_scan(work_dir, cfg, incremental=False)
            with GraphStore(work_dir / ".kavach" / "graph.sqlite") as store:
                for cid in relevant_check_ids:
                    chk = checks.get(cid)
                    if chk is None:
                        continue
                    predicted.extend(_extract_candidates_for_check(cid, chk.precheck, store))

        matched_preds: set[int] = set()
        matched_desc: list[str] = []
        missed_desc: list[str] = []

        for exp in expected:
            hit_idx: int | None = None
            for idx, cand in enumerate(predicted):
                if idx not in matched_preds and matches_expected_finding(exp, cand):
                    hit_idx = idx
                    break
            if hit_idx is not None:
                matched_preds.add(hit_idx)
                matched_desc.append(f"{exp.check_id}: {exp.description}")
                check_counts[exp.check_id][0] += 1
            else:
                missed_desc.append(f"{exp.check_id}: {exp.description}")
                check_counts[exp.check_id][2] += 1

        unexpected_desc: list[str] = []
        for idx, cand in enumerate(predicted):
            if idx not in matched_preds:
                unexpected_desc.append(f"{cand.check_id}: {cand.file}:{cand.start_line}")
                check_counts[cand.check_id][1] += 1

        tp = len(matched_desc)
        fp = len(unexpected_desc)
        fn = len(missed_desc)
        by_fixture[fname] = FixtureSecurityResult(
            fixture=fname,
            metrics=compute_metrics(tp, fp, fn),
            matched=matched_desc,
            missed=missed_desc,
            unexpected=unexpected_desc,
        )

    by_check: dict[str, CheckSecurityResult] = {}
    for cid, (tp, fp, fn) in sorted(check_counts.items()):
        m = compute_metrics(tp, fp, fn)
        by_check[cid] = CheckSecurityResult(
            check_id=cid,
            tp=tp,
            fp=fp,
            fn=fn,
            precision=m.precision,
            recall=m.recall,
        )

    agg_tp = sum(r.metrics.tp for r in by_fixture.values())
    agg_fp = sum(r.metrics.fp for r in by_fixture.values())
    agg_fn = sum(r.metrics.fn for r in by_fixture.values())
    return SecurityEvaluation(
        by_fixture=by_fixture,
        by_check=by_check,
        aggregate=compute_metrics(agg_tp, agg_fp, agg_fn),
    )
