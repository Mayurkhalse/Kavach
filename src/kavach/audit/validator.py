"""9-step validation pipeline for agent audit submissions (§10.8 & §10.9)."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from kavach.audit.catalog_loader import load_catalog
from kavach.audit.severity import compute_severity
from kavach.core.config import KavachConfig
from kavach.core.ids import finding_id
from kavach.core.models import (
    AuditTask,
    EdgeKind,
    Evidence,
    Finding,
    TaskResult,
    Verdict,
)
from kavach.graph.store import GraphStore
from kavach.parsing.snippets import extract_snippet, mask_secrets
from kavach.standards.store import StandardsStore


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _evidence_fingerprint(ev_list: list[Evidence]) -> str:
    parts = sorted(f"{e.file}:{e.start_line}-{e.end_line}:{e.snippet_sha256}" for e in ev_list)
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


def _verify_evidence_item(repo_root: Path, ev: Evidence) -> str | None:
    """Return error message if evidence is fabricated, stale, or out of bounds."""
    try:
        target = (repo_root / ev.file).resolve()
        target.relative_to(repo_root.resolve())
    except (OSError, ValueError):
        return f"Evidence file outside repo root: {ev.file}"

    if not target.is_file():
        return f"Evidence file does not exist: {ev.file}"

    try:
        actual_sha, _ = extract_snippet(target, ev.start_line, ev.end_line, store_snippet=False)
    except ValueError as exc:
        return f"Evidence line range invalid in {ev.file}: {exc}"

    if actual_sha != ev.snippet_sha256:
        return (
            f"Evidence hash mismatch for {ev.file}:{ev.start_line}-{ev.end_line} "
            f"(expected {actual_sha}, got {ev.snippet_sha256})"
        )
    return None


def submit_task_result(
    repo_root: Path,
    config: KavachConfig,
    task_id: str,
    raw_result: dict[str, Any] | TaskResult,
) -> dict[str, Any]:
    """Validate and persist a TaskResult; returns acceptance or structured rejection."""
    db_path = repo_root / ".kavach" / "graph.sqlite"
    with GraphStore(db_path) as store:
        row = store.conn.execute(
            "SELECT id, run_id, check_id, scope, status, attempts, payload FROM tasks WHERE id=?",
            (task_id,),
        ).fetchone()
        if row is None:
            return {"accepted": False, "errors": [f"Unknown task_id: {task_id}"]}

        task = AuditTask.model_validate_json(row["payload"])
        attempts = int(row["attempts"]) + 1
        max_attempts = config.audit.max_attempts

        # 1. Schema validation
        try:
            result = (
                raw_result
                if isinstance(raw_result, TaskResult)
                else TaskResult.model_validate(raw_result)
            )
        except Exception as exc:
            return _reject(store, task_id, attempts, max_attempts, [f"Schema error: {exc}"], raw_result)

        if result.task_id != task_id:
            return _reject(
                store,
                task_id,
                attempts,
                max_attempts,
                [f"task_id mismatch: expected {task_id}, got {result.task_id}"],
                raw_result,
            )

        # Handle verification tasks separately
        if task.task_type == "verify":
            return _handle_verify_submission(store, task, result, attempts, max_attempts, repo_root)

        checks_by_id = {c.id: c for c in load_catalog()}
        check = checks_by_id.get(task.check_id)
        if check is None:
            return _reject(store, task_id, attempts, max_attempts, [f"Unknown check: {task.check_id}"], raw_result)

        errors: list[str] = []

        # 2. Completeness
        expected_nodes = set(task.scope.get("nodes", []))
        assessed_nodes = [a.node_id for a in result.assessments]
        if set(assessed_nodes) != expected_nodes or len(assessed_nodes) != len(expected_nodes):
            errors.append(
                f"Completeness failure: expected assessments for {sorted(expected_nodes)}, "
                f"got {sorted(assessed_nodes)}"
            )

        # Allowed files set
        allowed_files = {f["file"] for f in task.files_to_read if "file" in f}
        for nid in expected_nodes:
            n = store.get_node(nid)
            if n and n.file:
                allowed_files.add(n.file)
            for e in store.get_edges_from(nid) + store.get_edges_to(nid):
                other = store.get_node(e.dst if e.src == nid else e.src)
                if other and other.file:
                    allowed_files.add(other.file)

        min_ev = check.evidence_rules.min_evidence_per_fail

        # 3, 4, 5, 6: Validate assessments
        pre_hard = task.precomputed.get("precheck", {}).get("hard_fact")
        pre_cand_ids = {
            c.get("node_id")
            for c in task.precomputed.get("precheck", {}).get("candidates", [])
            if isinstance(c, dict) and c.get("node_id")
        }

        for a in result.assessments:
            if a.verdict == Verdict.FAIL and len(a.evidence) < min_ev:
                errors.append(f"Node {a.node_id}: FAIL verdict requires at least {min_ev} evidence item(s)")
            for ev in a.evidence:
                if err := _verify_evidence_item(repo_root, ev):
                    errors.append(err)
                if allowed_files and ev.file not in allowed_files:
                    errors.append(f"Evidence file {ev.file} outside allowed scope/neighbors")
            if (
                a.verdict == Verdict.PASS
                and pre_hard == "no_authn_middleware"
                and a.node_id in pre_cand_ids
                and len(a.rationale.strip()) < 10
            ):
                errors.append(
                    f"Node {a.node_id}: precheck flagged no_authn_middleware; PASS requires explicit rationale"
                )

        # Validate findings
        for fsub in result.findings:
            if len(fsub.evidence) < min_ev:
                errors.append(f"Finding '{fsub.title}': requires at least {min_ev} evidence item(s)")
            for ev in fsub.evidence:
                if err := _verify_evidence_item(repo_root, ev):
                    errors.append(err)
                if allowed_files and ev.file not in allowed_files:
                    errors.append(f"Finding evidence file {ev.file} outside allowed scope/neighbors")

        # 8. Standards check
        standards = StandardsStore.load(repo_root, mode=config.standards.mode)
        for cre_id in check.cre:
            if not standards.has_cre(cre_id):
                errors.append(f"CRE {cre_id} missing from pinned snapshot")

        if errors:
            return _reject(store, task_id, attempts, max_attempts, errors, result.model_dump())

        # Accepted! Persist findings (with severity derivation & dedup)
        created_findings: list[str] = []
        verify_tasks_created: list[str] = []
        now = _utc_now()

        for fsub in result.findings:
            fp = _evidence_fingerprint(fsub.evidence)
            fid = finding_id(check.id, fp)

            is_pub = any(
                (n := store.get_node(nid)) is not None and bool(n.attrs.get("public_candidate", False))
                for nid in fsub.scope_nodes
            )
            touches_sens = _touches_sensitive(store, fsub.scope_nodes, config.audit.sensitive_models)

            final_sev, deriv = compute_severity(
                check.severity_default,
                severity_max=check.severity_max,
                exploitability=fsub.exploitability,
                is_public_candidate=is_pub,
                is_reachable=True,
                touches_sensitive_data=touches_sens,
            )

            # Mask snippets before storage
            masked_ev = [
                ev.model_copy(update={"snippet": mask_secrets(ev.snippet) if ev.snippet else None})
                for ev in fsub.evidence
            ]

            ver_status: Literal["unverified", "confirmed", "refuted", "uncertain", "not_required"] = (
                "unverified"
                if (
                    check.verification == "always"
                    or (check.verification == "second_pass_on_fail" and final_sev in ("high", "critical"))
                )
                else "not_required"
            )

            finding_obj = Finding(
                id=fid,
                run_id=task.run_id,
                check_id=check.id,
                title=fsub.title,
                description=fsub.description,
                severity=final_sev,
                severity_derivation=deriv,
                exploitability=fsub.exploitability,
                scope_nodes=fsub.scope_nodes,
                evidence=masked_ev,
                standards=task.standards,
                remediation=fsub.remediation,
                confidence=fsub.confidence,
                verification_status=ver_status,
            )

            store.conn.execute(
                """
                INSERT INTO findings(id, run_id, check_id, severity, verdict, data, status, first_seen, last_seen)
                VALUES (?, ?, ?, ?, 'fail', ?, 'open', ?, ?)
                ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen, data=excluded.data
                """,
                (fid, task.run_id, check.id, final_sev, finding_obj.model_dump_json(), now, now),
            )
            created_findings.append(fid)

            if ver_status == "unverified":
                vtid = f"tsk_ver_{uuid.uuid4().hex[:6]}"
                vtask = AuditTask(
                    task_id=vtid,
                    run_id=task.run_id,
                    check_id=check.id,
                    title=f"VERIFY: {fsub.title}",
                    standards=task.standards,
                    scope={"nodes": fsub.scope_nodes},
                    precomputed={"finding_id": fid, "claim": fsub.description, "evidence": [e.model_dump() for e in masked_ev]},
                    files_to_read=[{"file": e.file, "lines": [e.start_line, e.end_line]} for e in masked_ev],
                    instructions=(
                        "Second-pass verification: Does this code actually exhibit the issue described? "
                        "Can the cited condition be reached? Is there a mitigating control elsewhere? "
                        "Respond with PASS (refuted), FAIL (confirmed), or UNCERTAIN."
                    ),
                    task_type="verify",
                )
                store.conn.execute(
                    "INSERT INTO tasks(id, run_id, check_id, scope, status, attempts, payload) "
                    "VALUES (?, ?, ?, ?, 'pending', 0, ?)",
                    (vtid, task.run_id, check.id, json.dumps(fsub.scope_nodes), vtask.model_dump_json()),
                )
                verify_tasks_created.append(vtid)

        store.conn.execute(
            "UPDATE tasks SET status='accepted', attempts=? WHERE id=?", (attempts, task_id)
        )
        store.conn.execute(
            "INSERT INTO results(task_id, submitted_at, verdict, raw, validation) VALUES (?, ?, 'accepted', ?, ?)",
            (task_id, now, result.model_dump_json(), json.dumps({"valid": True})),
        )
        store.commit()
        return {
            "accepted": True,
            "task_id": task_id,
            "findings_recorded": created_findings,
            "verification_tasks_created": verify_tasks_created,
        }


def _touches_sensitive(store: GraphStore, node_ids: list[str], sensitive_models: list[str]) -> bool:
    sens_low = {m.lower() for m in sensitive_models}
    for nid in node_ids:
        for e in store.get_edges_from(nid):
            if e.kind == EdgeKind.HANDLED_BY:
                for de in store.get_edges_from(e.dst):
                    dn = store.get_node(de.dst)
                    if dn and any(s in dn.name.lower() for s in sens_low):
                        return True
    return False


def _handle_verify_submission(
    store: GraphStore,
    task: AuditTask,
    result: TaskResult,
    attempts: int,
    max_attempts: int,
    repo_root: Path,
) -> dict[str, Any]:
    for a in result.assessments:
        for ev in a.evidence:
            if err := _verify_evidence_item(repo_root, ev):
                return _reject(store, task.task_id, attempts, max_attempts, [err], result.model_dump())

    fid = task.precomputed.get("finding_id")
    if fid:
        frow = store.conn.execute("SELECT data FROM findings WHERE id=?", (fid,)).fetchone()
        if frow:
            finding = Finding.model_validate_json(frow["data"])
            verdicts = [a.verdict for a in result.assessments]
            if Verdict.FAIL in verdicts:
                finding.verification_status = "confirmed"
            elif all(v == Verdict.PASS for v in verdicts):
                finding.verification_status = "refuted"
                finding.status = "dismissed"
                finding.verification_notes = "; ".join(a.rationale for a in result.assessments)
            else:
                finding.verification_status = "uncertain"
            store.conn.execute(
                "UPDATE findings SET data=?, status=? WHERE id=?",
                (finding.model_dump_json(), finding.status, fid),
            )

    store.conn.execute("UPDATE tasks SET status='verified', attempts=? WHERE id=?", (attempts, task.task_id))
    store.conn.execute(
        "INSERT INTO results(task_id, submitted_at, verdict, raw, validation) VALUES (?, ?, 'verified', ?, ?)",
        (task.task_id, _utc_now(), result.model_dump_json(), json.dumps({"valid": True})),
    )
    store.commit()
    return {"accepted": True, "task_id": task.task_id, "verified_finding": fid}


def _reject(
    store: GraphStore,
    task_id: str,
    attempts: int,
    max_attempts: int,
    errors: list[str],
    raw: Any,
) -> dict[str, Any]:
    new_status = "rejected" if attempts >= max_attempts else "in_progress"
    store.conn.execute(
        "UPDATE tasks SET status=?, attempts=? WHERE id=?", (new_status, attempts, task_id)
    )
    store.conn.execute(
        "INSERT INTO results(task_id, submitted_at, verdict, raw, validation) VALUES (?, ?, 'rejected', ?, ?)",
        (task_id, _utc_now(), json.dumps(raw, default=str), json.dumps({"valid": False, "errors": errors})),
    )
    store.commit()
    return {
        "accepted": False,
        "task_id": task_id,
        "status": new_status,
        "attempts_remaining": max(0, max_attempts - attempts),
        "errors": errors,
    }
