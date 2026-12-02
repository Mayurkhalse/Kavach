"""Integration tests: scan, incremental scan, queries, and renderers on fixture repos."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from kavach.core.config import load_config
from kavach.core.models import NodeKind
from kavach.core.scanner import run_scan
from kavach.graph.queries import endpoint_card, trace_paths, view_subgraph
from kavach.graph.store import GraphStore
from kavach.render.html_out import render_html
from kavach.render.json_out import render_json
from kavach.render.mermaid import render_mermaid

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_react_express_scan_links_ui_to_api_and_db(tmp_path: Path) -> None:
    repo = tmp_path / "react_express"
    shutil.copytree(FIXTURES / "react_express", repo)
    cfg = load_config(repo)

    summary = run_scan(repo, cfg, incremental=True)
    assert summary.files["indexed"] == 4
    assert summary.files["errors"] == 0
    assert summary.coverage["ui_calls_linked_pct"] == 100.0

    with GraphStore(repo / ".kavach" / "graph.sqlite") as store:
        eps = store.get_all_nodes(NodeKind.ENDPOINT)
        ep_names = {e.name for e in eps}
        assert "GET /api/users" in ep_names
        assert "POST /api/users/{}" in ep_names
        assert "GET /health" in ep_names

        # Verify authn middleware attached to /api/users routes, not /health
        by_name = {e.name: e for e in eps}
        assert by_name["GET /api/users"].attrs["public_candidate"] is False
        assert by_name["POST /api/users/{}"].attrs["public_candidate"] is False
        assert by_name["GET /health"].attrs["public_candidate"] is True

        # Trace from UserList component to DataStore
        comp_nodes = store.find_nodes("UserList", kind="Component")
        assert comp_nodes
        paths = trace_paths(store, comp_nodes[0].id, to_kind="DataStore")
        assert len(paths) >= 1

        # Incremental rescan reuses all files
        summary2 = run_scan(repo, cfg, incremental=True)
        assert summary2.files["indexed"] == 0
        assert summary2.files["reused"] == 4

        # Renderers
        nodes, edges = view_subgraph(store, view="overview")
        mmd = render_mermaid(nodes, edges)
        assert "flowchart LR" in mmd
        jdata = json.loads(render_json(store, nodes, edges))
        assert jdata["schema_version"] == "1.0.0"
        html_out = render_html(store, nodes, edges)
        assert "Content-Security-Policy" in html_out
        assert "Kavach Map" in html_out


def test_vuln_mini_fastapi_scan_and_prechecks(tmp_path: Path) -> None:
    repo = tmp_path / "vuln_mini"
    shutil.copytree(FIXTURES / "vuln_mini", repo)
    cfg = load_config(repo)

    summary = run_scan(repo, cfg)
    assert summary.nodes.get("Endpoint", 0) == 3

    with GraphStore(repo / ".kavach" / "graph.sqlite") as store:
        card = endpoint_card(store, "GET", "/admin/users")
        assert card is not None
        assert card["endpoint"]["attrs"]["public_candidate"] is True

        user_card = endpoint_card(store, "GET", "/users/{}")
        assert user_card is not None
        assert user_card["endpoint"]["attrs"]["public_candidate"] is False

        signals = [f.data["kind"] for f in store.get_all_facts("sec.signal")]
        assert "hardcoded_secret_candidate" in signals
        assert "cors_wildcard" in signals
        assert "raw_sql_interpolation" in signals
