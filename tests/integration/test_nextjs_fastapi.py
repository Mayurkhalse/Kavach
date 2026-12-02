"""Integration tests for the nextjs_fastapi fixture (§6)."""

from __future__ import annotations

import shutil
from pathlib import Path

from kavach.core.config import load_config
from kavach.core.models import NodeKind
from kavach.core.scanner import run_scan
from kavach.graph.queries import trace_paths
from kavach.graph.store import GraphStore

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_nextjs_fastapi_full_scan_links_and_unresolved(tmp_path: Path) -> None:
    repo = tmp_path / "nextjs_fastapi"
    shutil.copytree(FIXTURES / "nextjs_fastapi", repo)
    cfg = load_config(repo)

    summary = run_scan(repo, cfg, incremental=False)
    assert summary.files["errors"] == 0

    with GraphStore(repo / ".kavach" / "graph.sqlite") as store:
        eps = {e.name: e for e in store.get_all_nodes(NodeKind.ENDPOINT)}
        assert "GET /api/items/{}" in eps
        assert "DELETE /api/items/{}" in eps
        assert "GET /api/health" in eps
        assert "GET /orders" in eps
        assert "POST /orders" in eps

        # Middleware matcher guards /api/items/{} and /orders, but NOT /api/health
        assert eps["GET /api/items/{}"].attrs["public_candidate"] is False
        assert eps["DELETE /api/items/{}"].attrs["public_candidate"] is False
        assert eps["GET /api/health"].attrs["public_candidate"] is True

        # Trace OrdersPage -> fetchOrders -> ApiCall -> GET /orders -> DataStore:Order
        pages = store.find_nodes("OrdersPage", kind="Component")
        assert pages
        paths = trace_paths(store, pages[0].id, to_kind="DataStore")
        assert len(paths) >= 1

        # Intentionally dynamic call fetchDynamic is reported as unresolved
        unr = store.get_unresolved(kind="api_call")
        assert len(unr) == 1
        assert "fetchDynamic" in unr[0].site or "api" in str(unr[0].hint)


def test_nextjs_fastapi_incremental_equivalence(tmp_path: Path) -> None:
    inc_repo = tmp_path / "inc"
    fresh_repo = tmp_path / "fresh"
    shutil.copytree(FIXTURES / "nextjs_fastapi", inc_repo)

    cfg_inc = load_config(inc_repo)
    run_scan(inc_repo, cfg_inc, incremental=False)

    # Modify health route to add POST handler
    health = inc_repo / "src" / "app" / "api" / "health" / "route.ts"
    health.write_text(
        health.read_text(encoding="utf-8") + "\nexport async function POST() { return null; }\n",
        encoding="utf-8",
    )
    shutil.copytree(inc_repo, fresh_repo, ignore=shutil.ignore_patterns(".kavach"))

    inc_sum = run_scan(inc_repo, cfg_inc, incremental=True)
    assert inc_sum.files["indexed"] == 1
    run_scan(fresh_repo, load_config(fresh_repo), incremental=False)

    with GraphStore(inc_repo / ".kavach" / "graph.sqlite") as s1, GraphStore(
        fresh_repo / ".kavach" / "graph.sqlite"
    ) as s2:
        n1 = {(n.id, n.kind.value, n.name) for n in s1.get_all_nodes()}
        n2 = {(n.id, n.kind.value, n.name) for n in s2.get_all_nodes()}
        e1 = {(e.src, e.dst, e.kind.value, e.confidence) for e in s1.get_all_edges()}
        e2 = {(e.src, e.dst, e.kind.value, e.confidence) for e in s2.get_all_edges()}
        assert n1 == n2
        assert e1 == e2
