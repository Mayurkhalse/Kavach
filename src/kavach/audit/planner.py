"""Audit planner: applicability, scope batching, precheck attachment, and persistence."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kavach.audit.catalog_loader import CheckDef, lint_catalog, load_catalog
from kavach.audit.prechecks.engine import run_precheck
from kavach.core.config import KavachConfig
from kavach.core.errors import NotScannedError, StandardsMissingError
from kavach.core.models import AuditTask, EdgeKind, Node, NodeKind
from kavach.graph.store import GraphStore
from kavach.standards.store import StandardsStore


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_matches_profile(
    check: CheckDef,
    profile: str,
    config: KavachConfig,
    include_tags: list[str] | None = None,
    exclude_ids: list[str] | None = None,
) -> bool:
    if exclude_ids and check.id in exclude_ids:
        return False
    if include_tags and not any(t in check.tags for t in include_tags):
        return False
    if profile == "quick":
        return "quick" in check.tags
    if profile == "resilience":
        return check.category == "resilience" or "resilience" in check.tags
    if profile == "standard":
        return "asvs-l1" in check.tags or check.detectable_by == "runtime-only"
    if profile == "deep":
        return True
    custom = config.audit.profiles.get(profile)
    if custom:
        if custom.exclude_checks and check.id in custom.exclude_checks:
            return False
        if custom.include_checks and check.id not in custom.include_checks:
            return False
        if custom.include_tags and not any(t in check.tags for t in custom.include_tags):
            return False
        if custom.exclude_tags and any(t in check.tags for t in custom.exclude_tags):
            return False
    return True


def _endpoint_risk_key(ep: Node) -> tuple[int, int, str]:
    pub = 0 if ep.attrs.get("public_candidate", True) else 1
    write = 0 if ep.attrs.get("method", "GET") in ("POST", "PUT", "PATCH", "DELETE") else 1
    return (pub, write, ep.id)


def _endpoint_context(ep: Node, store: GraphStore) -> dict[str, Any]:
    mws = store.get_edges_from(ep.id, kind=EdgeKind.GUARDED_BY.value)
    handlers = store.get_edges_from(ep.id, kind=EdgeKind.HANDLED_BY.value)
    callers = store.get_edges_to(ep.id, kind=EdgeKind.INVOKES.value)

    handler_info = None
    data_writes: list[str] = []
    files: set[str] = set()
    if ep.file:
        files.add(ep.file)

    for he in handlers:
        h = store.get_node(he.dst)
        if h:
            handler_info = {"file": h.file, "lines": [h.start_line or 1, h.end_line or 1]}
            if h.file:
                files.add(h.file)
            for de in store.get_edges_from(h.id):
                if de.kind in (EdgeKind.READS, EdgeKind.WRITES):
                    dn = store.get_node(de.dst)
                    if dn:
                        data_writes.append(dn.id)

    return {
        "handler": handler_info,
        "middleware_chain": [store.get_node(e.dst).name for e in mws if store.get_node(e.dst)],
        "authn_in_chain": not ep.attrs.get("public_candidate", True),
        "data_access": data_writes,
        "callers": [e.src for e in callers],
        "files": sorted(files),
    }


def plan_audit(
    repo_root: Path,
    config: KavachConfig,
    *,
    profile: str | None = None,
    include_tags: list[str] | None = None,
    exclude_ids: list[str] | None = None,
    max_tasks: int | None = None,
) -> dict[str, Any]:
    """Create an audit run, compute tasks, and persist to `graph.sqlite`."""
    db_path = repo_root / ".kavach" / "graph.sqlite"
    if not db_path.is_file():
        raise NotScannedError("Graph not found. Run `kavach scan` first.")

    prof = profile or config.audit.profile
    standards = StandardsStore.load(repo_root, mode=config.standards.mode)
    checks = load_catalog()
    lint_errors = lint_catalog(checks, standards)
    if lint_errors:
        raise StandardsMissingError("Catalog lint failed: " + "; ".join(lint_errors))

    standards.write_lock(repo_root)
    lock_sha = standards.lock().sha256

    with GraphStore(db_path) as store:
        scan_id = store.get_meta("scan_id")
        if not scan_id:
            raise NotScannedError("No scan recorded. Run `kavach scan` first.")

        endpoints = sorted(store.get_all_nodes(NodeKind.ENDPOINT), key=_endpoint_risk_key)
        all_nodes = store.get_all_nodes()
        run_id = f"run_{uuid.uuid4().hex[:8]}"

        store.conn.execute(
            "INSERT INTO audit_runs(id, started_at, profile, standards_lock, graph_scan_id, status) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, _utc_now(), prof, lock_sha, scan_id, "planned"),
        )

        tasks_created: list[AuditTask] = []
        not_assessed_runtime: list[dict[str, Any]] = []
        not_applicable: list[dict[str, Any]] = []

        for check in checks:
            if not _check_matches_profile(check, prof, config, include_tags, exclude_ids):
                not_applicable.append({"check_id": check.id, "reason": "excluded_by_profile"})
                continue

            if check.detectable_by == "runtime-only":
                not_assessed_runtime.append(
                    {
                        "check_id": check.id,
                        "title": check.title,
                        "reason": "runtime_only",
                        "note": check.runtime_note,
                    }
                )
                continue

            pre_res = run_precheck(check.precheck, store)

            # Build standards refs
            std_refs: list[dict[str, Any]] = []
            for cre_id in check.cre:
                for ref in standards.refs_for(cre_id):
                    std_refs.append({"cre": cre_id, "standard": ref.standard, "section_id": ref.section_id})

            # Scope batches
            if check.scope_strategy in ("per_endpoint", "per_endpoint_batch") and endpoints:
                bsize = 1 if check.scope_strategy == "per_endpoint" else max(1, check.batch_size)
                batches = [endpoints[i : i + bsize] for i in range(0, len(endpoints), bsize)]
            else:
                scope_nodes = endpoints if endpoints else all_nodes[:20]
                batches = [scope_nodes] if scope_nodes else []

            for batch in batches:
                node_ids = [n.id for n in batch]
                precomputed: dict[str, Any] = {"precheck": pre_res}
                files_to_read_set: set[str] = set()
                for n in batch:
                    if n.kind == NodeKind.ENDPOINT:
                        ctx_info = _endpoint_context(n, store)
                        precomputed[n.id] = ctx_info
                        files_to_read_set.update(ctx_info["files"])
                    elif n.file:
                        files_to_read_set.add(n.file)

                for cand in pre_res.get("candidates", []):
                    if isinstance(cand, dict) and cand.get("file"):
                        files_to_read_set.add(cand["file"])

                tid = f"tsk_{uuid.uuid4().hex[:8]}"
                task = AuditTask(
                    task_id=tid,
                    run_id=run_id,
                    check_id=check.id,
                    title=check.title,
                    standards=std_refs,
                    scope={"nodes": node_ids},
                    precomputed=precomputed,
                    files_to_read=[{"file": f} for f in sorted(files_to_read_set)],
                    instructions=check.agent_prompt.strip(),
                    evidence_rules=check.evidence_rules.model_dump(),
                    attempts_remaining=config.audit.max_attempts,
                )
                tasks_created.append(task)

        cap = max_tasks if max_tasks is not None else config.audit.max_tasks
        if cap and cap > 0:
            tasks_created = tasks_created[:cap]

        for t in tasks_created:
            store.conn.execute(
                "INSERT INTO tasks(id, run_id, check_id, scope, status, attempts, payload) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    t.task_id,
                    run_id,
                    t.check_id,
                    json.dumps(t.scope["nodes"]),
                    "pending",
                    0,
                    t.model_dump_json(),
                ),
            )

        store.set_meta(f"run:{run_id}:runtime_only", json.dumps(not_assessed_runtime))
        store.set_meta(f"run:{run_id}:not_applicable", json.dumps(not_applicable))
        store.commit()

    return {
        "run_id": run_id,
        "profile": prof,
        "standards_lock": lock_sha[:12],
        "endpoints": len(endpoints),
        "tasks_total": len(tasks_created),
        "runtime_only_checks": len(not_assessed_runtime),
        "not_applicable_checks": len(not_applicable),
    }


def next_tasks(repo_root: Path, run_id: str, count: int = 1) -> list[AuditTask]:
    """Fetch the next `count` pending/in_progress tasks and mark them in_progress."""
    db_path = repo_root / ".kavach" / "graph.sqlite"
    with GraphStore(db_path) as store:
        rows = store.conn.execute(
            "SELECT id, payload FROM tasks WHERE run_id=? AND status IN ('pending', 'in_progress') LIMIT ?",
            (run_id, count),
        ).fetchall()
        out: list[AuditTask] = []
        for r in rows:
            store.conn.execute(
                "UPDATE tasks SET status='in_progress' WHERE id=?", (r["id"],)
            )
            out.append(AuditTask.model_validate_json(r["payload"]))
        store.commit()
        return out
