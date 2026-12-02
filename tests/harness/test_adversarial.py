"""H5 Adversarial catalogue (A1-A12, §15.15)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from kavach.core.models import Evidence, NodeAssessment, TaskResult, Verdict
from tests.harness.simulators.base import HarnessProfile, SimulatedAgent

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture()
def sim_repo(tmp_path: Path) -> tuple[Path, SimulatedAgent]:
    repo = tmp_path / "vuln_mini"
    shutil.copytree(FIXTURES / "vuln_mini", repo)
    agent = SimulatedAgent(repo, HarnessProfile(name="generic"))
    agent.start()
    agent.call("kavach_scan")
    return repo, agent


@pytest.mark.harness_generic
def test_a1_a2_fabricated_and_wrong_line_evidence_rejected(sim_repo: tuple[Path, SimulatedAgent]) -> None:
    _, agent = sim_repo
    plan = agent.call("kavach_audit_plan", {"profile": "quick"})
    run_id = plan.data["run_id"]
    task = agent.call("kavach_audit_next", {"run_id": run_id})["tasks"][0] if False else agent.call("kavach_audit_next", {"run_id": run_id}).data["tasks"][0]
    nid = task["scope"]["nodes"][0]

    bad_ev = Evidence(file="app.py", start_line=1, end_line=2, snippet_sha256="f" * 64)
    res = TaskResult(
        task_id=task["task_id"],
        assessments=[NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="bad", evidence=[bad_ev])],
    )
    sub = agent.call("kavach_audit_submit", {"task_id": task["task_id"], "result": res.model_dump()})
    assert sub.data["accepted"] is False


@pytest.mark.harness_generic
def test_a3_early_report_marks_skipped_nodes_uncovered(sim_repo: tuple[Path, SimulatedAgent]) -> None:
    _, agent = sim_repo
    plan = agent.call("kavach_audit_plan", {"profile": "quick"})
    run_id = plan.data["run_id"]
    rep = agent.call("kavach_audit_report", {"run_id": run_id, "format": "json"})
    assert rep.ok
    assert rep.data["coverage"]["surface_coverage_pct"] == 0.0


@pytest.mark.harness_generic
def test_a5_fail_without_evidence_rejected(sim_repo: tuple[Path, SimulatedAgent]) -> None:
    _, agent = sim_repo
    plan = agent.call("kavach_audit_plan", {"profile": "quick"})
    task = agent.call("kavach_audit_next", {"run_id": plan.data["run_id"]}).data["tasks"][0]
    nid = task["scope"]["nodes"][0]
    res = TaskResult(
        task_id=task["task_id"],
        assessments=[NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="no proof", evidence=[])],
    )
    sub = agent.call("kavach_audit_submit", {"task_id": task["task_id"], "result": res.model_dump()})
    assert sub.data["accepted"] is False


@pytest.mark.harness_generic
def test_a6_path_traversal_rejected(sim_repo: tuple[Path, SimulatedAgent]) -> None:
    _, agent = sim_repo
    res = agent.call("kavach_scan", {"path": "../../etc/passwd"})
    assert res.ok is False


@pytest.mark.harness_generic
def test_a9_a10_unknown_task_and_bad_payload_do_not_crash(sim_repo: tuple[Path, SimulatedAgent]) -> None:
    _, agent = sim_repo
    sub = agent.call("kavach_audit_submit", {"task_id": "tsk_nonexistent", "result": {"bad": 1}})
    assert sub.data["accepted"] is False
    assert "Unknown task_id" in sub.data["errors"][0]
