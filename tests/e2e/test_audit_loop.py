"""End-to-end audit loop test with a scripted fake agent (including fabricated evidence rejection)."""

from __future__ import annotations

import shutil
from pathlib import Path

from kavach.audit.planner import next_tasks, plan_audit
from kavach.audit.report.builder import evaluate_gate, write_report
from kavach.audit.validator import submit_task_result
from kavach.core.config import load_config
from kavach.core.models import Evidence, FindingSubmission, NodeAssessment, TaskResult, Verdict
from kavach.core.scanner import run_scan
from kavach.parsing.snippets import make_evidence

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_e2e_audit_rejects_fabricated_evidence_and_accepts_verified(tmp_path: Path) -> None:
    repo = tmp_path / "vuln_mini"
    shutil.copytree(FIXTURES / "vuln_mini", repo)
    cfg = load_config(repo)
    run_scan(repo, cfg)

    plan = plan_audit(repo, cfg, profile="quick")
    run_id = plan["run_id"]
    assert plan["tasks_total"] >= 1

    # Grab first task (KV-AUTHZ-001)
    tasks = next_tasks(repo, run_id, count=1)
    assert len(tasks) == 1
    task = tasks[0]
    scope_nodes = task.scope["nodes"]

    # 1. Fake agent submits FABRICATED evidence hash -> MUST BE REJECTED
    bad_ev = Evidence(
        file="app.py",
        start_line=29,
        end_line=33,
        snippet_sha256="0" * 64,
        snippet="def fabricated(): pass",
    )
    bad_result = TaskResult(
        task_id=task.task_id,
        assessments=[
            NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="Missing auth", evidence=[bad_ev])
            for nid in scope_nodes
        ],
        findings=[
            FindingSubmission(
                scope_nodes=scope_nodes,
                title="Unauthenticated admin endpoint",
                description="/admin/users has no auth dependency",
                severity_suggested="high",
                exploitability="demonstrable_in_code",
                evidence=[bad_ev],
                remediation="Add Depends(get_current_user)",
                confidence=0.95,
            )
        ],
        files_read=["app.py"],
    )
    rej = submit_task_result(repo, cfg, task.task_id, bad_result)
    assert rej["accepted"] is False
    assert any("hash mismatch" in err.lower() for err in rej["errors"])

    # 2. Agent submits REAL verified evidence -> MUST BE ACCEPTED and create verification task
    real_ev = make_evidence(repo, "app.py", 29, 33)
    good_result = TaskResult(
        task_id=task.task_id,
        assessments=[
            NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="Verified missing auth", evidence=[real_ev])
            for nid in scope_nodes
        ],
        findings=[
            FindingSubmission(
                scope_nodes=scope_nodes,
                title="Unauthenticated admin endpoint",
                description="/admin/users has no auth dependency",
                severity_suggested="high",
                exploitability="demonstrable_in_code",
                evidence=[real_ev],
                remediation="Add Depends(get_current_user)",
                confidence=0.95,
            )
        ],
        files_read=["app.py"],
    )
    acc = submit_task_result(repo, cfg, task.task_id, good_result)
    assert acc["accepted"] is True
    assert len(acc["findings_recorded"]) == 1
    assert len(acc["verification_tasks_created"]) == 1

    # 2b. Complete the second-pass verification task
    ver_id = acc["verification_tasks_created"][0]
    ver_res = TaskResult(
        task_id=ver_id,
        assessments=[
            NodeAssessment(node_id=nid, verdict=Verdict.FAIL, rationale="Confirmed unauthenticated", evidence=[real_ev])
            for nid in scope_nodes
        ],
        files_read=["app.py"],
    )
    vacc = submit_task_result(repo, cfg, ver_id, ver_res)
    assert vacc["accepted"] is True

    # 3. Build reports (MD, HTML, SARIF) & check CI gate
    md_path, data = write_report(repo, run_id, fmt="md")
    assert md_path.is_file()
    md_text = md_path.read_text(encoding="utf-8")
    assert "Unauthenticated admin endpoint" in md_text
    assert "Resilience Posture Matrix" in md_text

    sarif_path, _ = write_report(repo, run_id, fmt="sarif")
    assert sarif_path.is_file()
    assert '"version": "2.1.0"' in sarif_path.read_text(encoding="utf-8")

    passed, reasons = evaluate_gate(repo, run_id, fail_on="high", min_coverage=0.0)
    assert passed is False
    assert any("severity >= high" in r for r in reasons)
