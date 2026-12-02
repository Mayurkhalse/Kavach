"""MCP contract, path traversal guard, and agent installer tests."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from kavach.agents.installer import install_agent_files, remove_agent_files
from kavach.core.errors import PathGuardError
from kavach.mcp.guards import cap_response, safe_repo_path
from kavach.mcp.server import create_mcp_server

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_path_guard_blocks_traversal(tmp_path: Path) -> None:
    with pytest.raises(PathGuardError):
        safe_repo_path(tmp_path, "../../etc/passwd")
    with pytest.raises(PathGuardError):
        safe_repo_path(tmp_path, str(tmp_path.parent / "outside.txt"))
    inside = safe_repo_path(tmp_path, "sub/file.py")
    assert inside == (tmp_path / "sub" / "file.py").resolve()


def test_response_cap_truncates_gracefully() -> None:
    big = {"items": [f"item_{i}" for i in range(500)]}
    out = cap_response(big, max_chars=200)
    assert len(out) <= 200
    assert "truncated" in out


def test_mcp_server_tools_registered_and_callable(tmp_path: Path) -> None:
    repo = tmp_path / "react_express"
    shutil.copytree(FIXTURES / "react_express", repo)
    mcp = create_mcp_server(repo_root=repo)
    # Verify tools are registered
    tool_names = set(mcp._tool_manager._tools.keys())
    assert "kavach_scan" in tool_names
    assert "kavach_trace" in tool_names
    assert "kavach_audit_plan" in tool_names
    assert "kavach_standard_lookup" in tool_names

    # Invoke kavach_scan and kavach_graph_summary directly
    scan_fn = mcp._tool_manager._tools["kavach_scan"].fn
    scan_res = json.loads(scan_fn())
    assert scan_res["files"]["indexed"] == 4

    summary_fn = mcp._tool_manager._tools["kavach_graph_summary"].fn
    sum_res = json.loads(summary_fn())
    assert sum_res["nodes"]["Endpoint"] == 3

    find_res = json.loads(mcp._tool_manager._tools["kavach_find_node"].fn(query="users"))
    assert len(find_res["nodes"]) >= 1

    node_res = json.loads(mcp._tool_manager._tools["kavach_node"].fn(id="endpoint:GET:/api/users"))
    assert node_res["node"]["name"] == "GET /api/users"

    nbr_res = json.loads(mcp._tool_manager._tools["kavach_neighbors"].fn(id="endpoint:GET:/api/users"))
    assert len(nbr_res["nodes"]) >= 1

    tr_res = json.loads(mcp._tool_manager._tools["kavach_trace"].fn(from_id="endpoint:GET:/api/users"))
    assert "paths" in tr_res

    imp_res = json.loads(mcp._tool_manager._tools["kavach_impact"].fn(id="endpoint:GET:/api/users"))
    assert imp_res["total"] >= 1

    ep_res = json.loads(mcp._tool_manager._tools["kavach_endpoint"].fn(method="GET", path="/api/users"))
    assert ep_res["endpoint"]["name"] == "GET /api/users"

    unr_res = json.loads(mcp._tool_manager._tools["kavach_unresolved"].fn())
    assert "unresolved" in unr_res

    mmd_res = mcp._tool_manager._tools["kavach_render"].fn(view="overview", format="mermaid")
    assert "flowchart LR" in mmd_res

    std_res = json.loads(mcp._tool_manager._tools["kavach_standard_lookup"].fn(query="270-568"))
    assert std_res["cre_id"] == "270-568"

    srch_res = json.loads(mcp._tool_manager._tools["kavach_standard_search"].fn(text="SQL"))
    assert len(srch_res["matches"]) >= 1

    # Audit status via MCP
    plan_res = json.loads(mcp._tool_manager._tools["kavach_audit_plan"].fn(profile="quick"))
    st_res = json.loads(mcp._tool_manager._tools["kavach_audit_status"].fn(run_id=plan_res["run_id"]))
    assert st_res["run_id"] == plan_res["run_id"]

    # Render JSON & HTML via MCP
    j_res = json.loads(mcp._tool_manager._tools["kavach_render"].fn(view="overview", format="json"))
    assert Path(j_res["path"]).is_file()
    h_res = json.loads(mcp._tool_manager._tools["kavach_render"].fn(view="overview", format="html"))
    assert Path(h_res["path"]).is_file()

    # Resolve/dismiss unresolved via MCP (unknown id returns ok=False cleanly)
    res_unr = json.loads(mcp._tool_manager._tools["kavach_resolve_unresolved"].fn(id="unr:nonexistent", dismiss=True))
    assert res_unr["ok"] is False


def test_agent_installer_idempotent_and_removable(tmp_path: Path) -> None:
    written = install_agent_files(tmp_path, agent="all")
    assert (tmp_path / "AGENTS.md").is_file()
    assert (tmp_path / "CLAUDE.md").is_file()
    assert (tmp_path / ".mcp.json").is_file()
    assert len(written) >= 4

    # Re-running does not duplicate markers
    install_agent_files(tmp_path, agent="all")
    text = (tmp_path / "AGENTS.md").read_text(encoding="utf-8")
    assert text.count("<!-- kavach:begin -->") == 1

    reverted = remove_agent_files(tmp_path)
    assert len(reverted) >= 2
    assert "<!-- kavach:begin -->" not in (tmp_path / "AGENTS.md").read_text(encoding="utf-8")
