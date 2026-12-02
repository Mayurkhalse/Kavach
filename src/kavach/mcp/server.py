"""Kavach MCP server (stdio transport via FastMCP, §11.2 & §11.3)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer

from kavach.audit.coverage import compute_coverage
from kavach.audit.planner import next_tasks, plan_audit
from kavach.audit.report.builder import write_report
from kavach.audit.validator import submit_task_result
from kavach.core.config import load_config
from kavach.core.errors import NotScannedError, UnknownNodeError
from kavach.core.ids import edge_id
from kavach.core.models import Edge, EdgeKind, Evidence
from kavach.core.scanner import run_scan
from kavach.graph.queries import (
    endpoint_card,
    graph_summary,
    impact,
    neighbors,
    trace_paths,
    view_subgraph,
)
from kavach.graph.store import GraphStore
from kavach.mcp.guards import cap_response, safe_repo_path
from kavach.parsing.snippets import extract_snippet
from kavach.render.dot import render_dot, render_graphml
from kavach.render.html_out import render_html
from kavach.render.json_out import render_json
from kavach.render.mermaid import render_mermaid
from kavach.standards.store import StandardsStore


def _repo_root() -> Path:
    return Path(os.environ.get("KAVACH_REPO", os.getcwd())).resolve()


def _open_store(root: Path) -> GraphStore:
    db_path = root / ".kavach" / "graph.sqlite"
    if not db_path.is_file():
        raise NotScannedError("Graph not found. Run `kavach_scan` first.")
    return GraphStore(db_path)


def create_mcp_server(repo_root: Path | None = None) -> MCPServer:
    mcp = MCPServer("kavach")

    def get_root() -> Path:
        return (repo_root or _repo_root()).resolve()

    @mcp.tool()
    def kavach_scan(path: str | None = None, incremental: bool = True) -> str:
        """Scan the repository and build/refresh the coupling graph."""
        root = safe_repo_path(get_root(), path)
        cfg = load_config(root)
        summary = run_scan(root, cfg, incremental=incremental)
        return cap_response(summary.model_dump(), cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_graph_summary() -> str:
        """Return node, edge, and unresolved counts for the scanned graph."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            return cap_response(graph_summary(store), cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_find_node(query: str, kind: str | None = None, limit: int = 20) -> str:
        """Fuzzy-search graph nodes by name, ID, or file path."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            nodes = [n.model_dump() for n in store.find_nodes(query, kind=kind, limit=limit)]
            return cap_response({"nodes": nodes}, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_node(id: str) -> str:
        """Get full details and edge counts for a specific node ID."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            n = store.get_node(id)
            if n is None:
                raise UnknownNodeError(f"Unknown node: {id}")
            in_e = store.get_edges_to(id)
            out_e = store.get_edges_from(id)
            return cap_response(
                {"node": n.model_dump(), "in_edges": len(in_e), "out_edges": len(out_e)},
                cfg.mcp.max_response_chars,
            )

    @mcp.tool()
    def kavach_neighbors(
        id: str,
        direction: str = "both",
        edge_kinds: list[str] | None = None,
        depth: int = 1,
        min_confidence: float = 0.0,
    ) -> str:
        """Return the neighborhood subgraph around `id`."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            res = neighbors(
                store,
                id,
                direction=direction,
                edge_kinds=edge_kinds,
                depth=depth,
                min_confidence=min_confidence,
            )
            return cap_response(res, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_trace(
        from_id: str,
        to_kind: str | None = None,
        to_id: str | None = None,
        max_depth: int = 8,
        min_confidence: float = 0.0,
    ) -> str:
        """Trace directed request paths from `from_id` to `to_kind` or `to_id`."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            paths = trace_paths(
                store,
                from_id,
                to_kind=to_kind,
                to_id=to_id,
                max_depth=max_depth,
                min_confidence=min_confidence,
            )
            return cap_response({"paths": paths}, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_impact(id: str, depth: int = 5) -> str:
        """Find all upstream nodes that depend on `id`."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            return cap_response(impact(store, id, depth=depth), cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_endpoint(method: str, path: str) -> str:
        """Get full endpoint card (middleware, handler, data access, callers)."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            card = endpoint_card(store, method, path)
            if card is None:
                raise UnknownNodeError(f"Endpoint not found: {method} {path}")
            return cap_response(card, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_unresolved(kind: str | None = None, limit: int = 50) -> str:
        """List open unresolved items with hints."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            items = [u.model_dump() for u in store.get_unresolved(kind=kind, limit=limit)]
            return cap_response({"unresolved": items}, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_resolve_unresolved(
        id: str,
        targets: list[str] | None = None,
        evidence: list[dict[str, Any]] | None = None,
        rationale: str = "",
        dismiss: bool = False,
    ) -> str:
        """Resolve or dismiss an unresolved item after verifying evidence hashes."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            item = store.get_unresolved_by_id(id)
            if item is None:
                return cap_response({"ok": False, "error": f"Unknown unresolved item: {id}"})
            if dismiss:
                store.update_unresolved_status(id, "dismissed", {"rationale": rationale})
                store.commit()
                return cap_response({"ok": True, "status": "dismissed"})

            ev_objs = [Evidence.model_validate(e) for e in (evidence or [])]
            for ev in ev_objs:
                target_file = safe_repo_path(root, ev.file)
                actual_sha, _ = extract_snippet(target_file, ev.start_line, ev.end_line, store_snippet=False)
                if actual_sha != ev.snippet_sha256:
                    return cap_response({"ok": False, "error": f"Evidence hash mismatch in {ev.file}"})

            created = []
            for tid in targets or []:
                if store.get_node(tid) is None:
                    return cap_response({"ok": False, "error": f"Target node {tid} not in graph"})
                eid = edge_id(item.site, tid, EdgeKind.INVOKES.value)
                edge = Edge(
                    id=eid,
                    src=item.site,
                    dst=tid,
                    kind=EdgeKind.INVOKES,
                    confidence=0.85,
                    provenance="agent",
                    resolver="agent_resolution@0.1.0",
                    evidence=ev_objs,
                    attrs={"rationale": rationale},
                )
                store.upsert_edges([edge])
                created.append(eid)

            store.update_unresolved_status(id, "resolved_agent", {"targets": targets or [], "rationale": rationale})
            store.commit()
            return cap_response({"ok": True, "status": "resolved_agent", "edges_created": created}, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_render(view: str = "overview", format: str = "mermaid", focus: str | None = None) -> str:
        """Render a graph view in mermaid, json, html, dot, or graphml."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            nodes, edges = view_subgraph(store, view=view, focus=focus, min_confidence=cfg.graph.min_confidence_display)
            if format == "mermaid":
                return render_mermaid(nodes, edges, max_nodes=cfg.graph.mermaid_max_nodes)
            out_dir = root / ".kavach" / "out"
            out_dir.mkdir(parents=True, exist_ok=True)
            if format == "json":
                p = out_dir / "graph.json"
                p.write_text(render_json(store, nodes, edges, repo_name=cfg.project.name), encoding="utf-8")
            elif format == "html":
                p = out_dir / "graph.html"
                p.write_text(render_html(store, nodes, edges, repo_name=cfg.project.name), encoding="utf-8")
            elif format == "dot":
                p = out_dir / "graph.dot"
                p.write_text(render_dot(nodes, edges), encoding="utf-8")
            else:
                p = out_dir / "graph.graphml"
                p.write_text(render_graphml(nodes, edges), encoding="utf-8")
            return cap_response({"path": str(p)}, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_audit_plan(
        profile: str = "standard",
        include: list[str] | None = None,
        exclude: list[str] | None = None,
    ) -> str:
        """Plan a standards-grounded security audit run."""
        root = get_root()
        cfg = load_config(root)
        res = plan_audit(root, cfg, profile=profile, include_tags=include, exclude_ids=exclude)
        return cap_response(res, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_audit_next(run_id: str, count: int = 1) -> str:
        """Fetch the next pending audit task(s) with precomputed facts and evidence rules."""
        root = get_root()
        cfg = load_config(root)
        tasks = [t.model_dump() for t in next_tasks(root, run_id, count=count)]
        return cap_response({"tasks": tasks}, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_audit_submit(task_id: str, result: dict[str, Any]) -> str:
        """Submit a structured TaskResult for validation."""
        root = get_root()
        cfg = load_config(root)
        res = submit_task_result(root, cfg, task_id, result)
        return cap_response(res, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_audit_status(run_id: str) -> str:
        """Return audit run progress and surface coverage so far."""
        root = get_root()
        cfg = load_config(root)
        with _open_store(root) as store:
            cov = compute_coverage(store, run_id)
            return cap_response({"run_id": run_id, **cov}, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_audit_report(run_id: str, format: str = "md") -> str:
        """Build the final audit report (md, html, json, sarif)."""
        root = get_root()
        cfg = load_config(root)
        p, data = write_report(root, run_id, fmt=format)
        return cap_response({"path": str(p), "summary": data["summary"], "coverage": data["coverage"]}, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_standard_lookup(query: str) -> str:
        """Look up a CRE ID (e.g. '270-568') or standard section (e.g. 'CWE-89')."""
        root = get_root()
        cfg = load_config(root)
        std = StandardsStore.load(root, mode=cfg.standards.mode)
        if std.has_cre(query):
            return cap_response(std.get_cre(query).model_dump(), cfg.mcp.max_response_chars)
        matches = std.search(query, limit=10)
        return cap_response({"matches": [m.model_dump() for m in matches]}, cfg.mcp.max_response_chars)

    @mcp.tool()
    def kavach_standard_search(text: str) -> str:
        """Search OpenCRE entries by keyword."""
        root = get_root()
        cfg = load_config(root)
        std = StandardsStore.load(root, mode=cfg.standards.mode)
        matches = std.search(text, limit=20)
        return cap_response({"matches": [m.model_dump() for m in matches]}, cfg.mcp.max_response_chars)

    @mcp.prompt("kavach-security-audit")
    def prompt_security_audit() -> str:
        return (
            "1. Call kavach_scan if no graph exists.\n"
            "2. Call kavach_audit_plan(profile='standard').\n"
            "3. Loop kavach_audit_next -> read ONLY listed files -> kavach_audit_submit with exact SHA-256 snippet hashes.\n"
            "4. Never fabricate evidence; use 'uncertain' when unsure.\n"
            "5. Finish with kavach_audit_report and present coverage + not-assessed items."
        )

    @mcp.prompt("kavach-debug-trace")
    def prompt_debug_trace() -> str:
        return (
            "1. Call kavach_find_node or kavach_endpoint before grepping.\n"
            "2. Call kavach_trace to inspect the full UI -> API -> Middleware -> Handler -> Data path.\n"
            "3. Treat edges < 0.5 confidence as hypotheses and verify in code."
        )

    return mcp


def run_stdio_server() -> None:
    server = create_mcp_server()
    server.run(transport="stdio")
