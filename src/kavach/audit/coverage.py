"""Audit coverage accounting (§10.12)."""

from __future__ import annotations

import json
from typing import Any

from kavach.graph.store import GraphStore


def compute_coverage(store: GraphStore, run_id: str) -> dict[str, Any]:
    task_rows = store.conn.execute(
        "SELECT id, check_id, scope, status FROM tasks WHERE run_id=?", (run_id,)
    ).fetchall()

    total_tasks = len(task_rows)
    completed_tasks = sum(1 for r in task_rows if r["status"] in ("accepted", "verified"))
    rejected_tasks = sum(1 for r in task_rows if r["status"] == "rejected")
    pending_tasks = sum(1 for r in task_rows if r["status"] in ("pending", "in_progress"))

    all_scope_nodes: set[str] = set()
    assessed_nodes: set[str] = set()
    not_assessed_items: list[dict[str, Any]] = []

    for r in task_rows:
        nodes = json.loads(r["scope"] or "[]")
        all_scope_nodes.update(nodes)
        if r["status"] in ("accepted", "verified"):
            assessed_nodes.update(nodes)
        else:
            reason = "rejected_after_retries" if r["status"] == "rejected" else "out_of_budget"
            not_assessed_items.append(
                {"task_id": r["id"], "check_id": r["check_id"], "nodes": nodes, "reason": reason}
            )

    runtime_raw = store.get_meta(f"run:{run_id}:runtime_only", "[]") or "[]"
    for item in json.loads(runtime_raw):
        not_assessed_items.append(item)

    surface_pct = (
        round(100.0 * len(assessed_nodes) / len(all_scope_nodes), 1)
        if all_scope_nodes
        else (100.0 if completed_tasks == total_tasks else 0.0)
    )

    res_rows = store.conn.execute(
        """
        SELECT r.verdict FROM results r
        JOIN tasks t ON r.task_id = t.id
        WHERE t.run_id=?
        """,
        (run_id,),
    ).fetchall()
    total_subs = len(res_rows)
    accepted_subs = sum(1 for r in res_rows if r["verdict"] in ("accepted", "verified"))
    evidence_integrity_pct = round(100.0 * accepted_subs / total_subs, 1) if total_subs else 100.0

    return {
        "tasks_total": total_tasks,
        "tasks_completed": completed_tasks,
        "tasks_rejected": rejected_tasks,
        "tasks_pending": pending_tasks,
        "surface_coverage_pct": surface_pct,
        "assessed_nodes": len(assessed_nodes),
        "in_scope_nodes": len(all_scope_nodes),
        "evidence_integrity_pct": evidence_integrity_pct,
        "not_assessed": not_assessed_items,
    }
