"""Evidence validation matrix tests (§5)."""

from __future__ import annotations

import shutil
from pathlib import Path

from kavach.audit.planner import next_tasks, plan_audit
from kavach.audit.validator import submit_task_result
from kavach.core.config import load_config
from kavach.core.models import Evidence, NodeAssessment, TaskResult, Verdict
from kavach.core.scanner import run_scan
from kavach.parsing.snippets import make_evidence

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _setup_task(tmp_path: Path) -> tuple[Path, object, str, list[str]]:
    repo = tmp_path / "vuln_mini"
    shutil.copytree(FIXTURES / "vuln_mini", repo)
    cfg = load_config(repo)
    run_scan(repo, cfg, incremental=False)
    plan = plan_audit(repo, cfg, profile="quick")
    tasks = next_tasks(repo, plan["run_id"], count=1)
    assert tasks
    t = tasks[0]
    return repo, cfg, t.task_id, t.scope["nodes"]


def test_evidence_validation_rejects_bad_and_accepts_valid(tmp_path: Path) -> None:
    repo, cfg, task_id, scope_nodes = _setup_task(tmp_path)

    # 1. Missing evidence on FAIL -> rejected
    res_missing = TaskResult(
        task_id=task_id,
        assessments=[
            NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="missing ev", evidence=[])
            for nid in scope_nodes
        ],
    )
    assert submit_task_result(repo, cfg, task_id, res_missing)["accepted"] is False  # type: ignore[arg-type]

    # 2. Fabricated / incorrect hash -> rejected
    bad_hash_ev = Evidence(file="app.py", start_line=1, end_line=2, snippet_sha256="a" * 64)
    res_bad_hash = TaskResult(
        task_id=task_id,
        assessments=[
            NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="bad hash", evidence=[bad_hash_ev])
            for nid in scope_nodes
        ],
    )
    assert submit_task_result(repo, cfg, task_id, res_bad_hash)["accepted"] is False  # type: ignore[arg-type]

    # 3. Evidence outside declared scope -> rejected
    outside_ev = make_evidence(repo, "requirements.txt", 1, 1)
    res_outside = TaskResult(
        task_id=task_id,
        assessments=[
            NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="outside", evidence=[outside_ev])
            for nid in scope_nodes
        ],
    )
    out_rej = submit_task_result(repo, cfg, task_id, res_outside)  # type: ignore[arg-type]
    assert out_rej["accepted"] is False
    assert any("outside allowed scope" in e for e in out_rej["errors"])


def test_stale_evidence_after_source_modification_is_rejected(tmp_path: Path) -> None:
    repo, cfg, task_id, scope_nodes = _setup_task(tmp_path)
    valid_ev = make_evidence(repo, "app.py", 32, 36)

    # Modify app.py so the cached hash becomes stale
    app_py = repo / "app.py"
    app_py.write_text(app_py.read_text(encoding="utf-8").replace("Missing authn!", "Modified comment"), encoding="utf-8")

    res_stale = TaskResult(
        task_id=task_id,
        assessments=[
            NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="stale", evidence=[valid_ev])
            for nid in scope_nodes
        ],
    )
    rej = submit_task_result(repo, cfg, task_id, res_stale)  # type: ignore[arg-type]
    assert rej["accepted"] is False
    assert any("hash mismatch" in e.lower() for e in rej["errors"])


def test_valid_evidence_is_accepted(tmp_path: Path) -> None:
    repo, cfg, task_id, scope_nodes = _setup_task(tmp_path)
    valid_ev = make_evidence(repo, "app.py", 32, 36)
    res_ok = TaskResult(
        task_id=task_id,
        assessments=[
            NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="verified", evidence=[valid_ev])
            for nid in scope_nodes
        ],
    )
    acc = submit_task_result(repo, cfg, task_id, res_ok)  # type: ignore[arg-type]
    assert acc["accepted"] is True
