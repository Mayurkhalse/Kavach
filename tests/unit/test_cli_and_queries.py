"""Tests for CLI commands, DOT/GraphML renderers, dotenv extractor, and standards queries."""

from __future__ import annotations

import shutil
from pathlib import Path

from typer.testing import CliRunner

from kavach.audit.report.builder import diff_runs
from kavach.cli.app import app
from kavach.core.config import load_config
from kavach.core.scanner import run_scan
from kavach.graph.queries import impact, neighbors, view_subgraph
from kavach.graph.store import GraphStore
from kavach.render.dot import render_dot, render_graphml
from kavach.resolvers.middleware import categorise_middleware
from kavach.standards.opencre_client import fetch_cre_online
from kavach.standards.store import StandardsStore

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
runner = CliRunner()


def test_cli_init_scan_graph_trace_audit_and_doctor(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(FIXTURES / "react_express", repo)
    (repo / ".env").write_text("DB_URL=postgres://localhost/test\n", encoding="utf-8")

    r_init = runner.invoke(app, ["--repo", str(repo), "init", "--agent", "claude", "--yes"])
    assert r_init.exit_code == 0
    assert (repo / "kavach.toml").is_file()

    r_scan = runner.invoke(app, ["--repo", str(repo), "--json", "scan"])
    assert r_scan.exit_code == 0

    r_graph = runner.invoke(app, ["--repo", str(repo), "graph", "--format", "dot"])
    assert r_graph.exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "graph", "--format", "json"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "graph", "--format", "mermaid"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "graph", "--format", "html"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "graph", "--format", "graphml"]).exit_code == 0

    r_trace = runner.invoke(app, ["--repo", str(repo), "trace", "UserList"])
    assert r_trace.exit_code == 0

    r_doc = runner.invoke(app, ["--repo", str(repo), "--json", "doctor"])
    assert r_doc.exit_code == 0

    r_lint = runner.invoke(app, ["--repo", str(repo), "check", "lint"])
    assert r_lint.exit_code == 0

    r_std = runner.invoke(app, ["--repo", str(repo), "standards", "show", "270-568"])
    assert r_std.exit_code == 0

    r_plan = runner.invoke(app, ["--repo", str(repo), "--json", "audit", "plan", "--profile", "quick"])
    assert r_plan.exit_code == 0
    import json
    run_id = json.loads(r_plan.stdout)["run_id"]

    assert runner.invoke(app, ["--repo", str(repo), "audit", "next", "--run", run_id]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "audit", "status", "--run", run_id]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "audit", "report", "--run", run_id, "--format", "html"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "audit", "gate", "--run", run_id, "--min-coverage", "0"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "unresolved", "list"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "check", "list"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "standards", "sync"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "impact", "endpoint:GET:/api/users"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "clean"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "clean", "--all"]).exit_code == 0
    assert runner.invoke(app, ["--repo", str(repo), "init", "--remove"]).exit_code == 0


def test_dot_graphml_and_queries(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(FIXTURES / "react_express", repo)
    cfg = load_config(repo)
    run_scan(repo, cfg)

    with GraphStore(repo / ".kavach" / "graph.sqlite") as store:
        nodes, edges = view_subgraph(store, view="ui-api")
        dot_out = render_dot(nodes, edges)
        assert "digraph kavach" in dot_out
        gml_out = render_graphml(nodes, edges)
        assert "<graphml" in gml_out

        eps = store.find_nodes("users", kind="Endpoint")
        assert eps
        sub = neighbors(store, eps[0].id, depth=2)
        assert len(sub["nodes"]) >= 1
        imp = impact(store, eps[0].id, depth=3)
        assert imp["total"] >= 1


def test_standards_store_queries() -> None:
    std = StandardsStore.load()
    cre = std.get_cre("270-568")
    assert cre.cre_id == "270-568"
    assert std.refs_for("270-568", "CWE")
    assert std.cres_for_standard("CWE", "CWE-306")
    assert std.search("SQL")

    assert categorise_middleware("requireAdmin")[0] == "authz"
    assert categorise_middleware("myRateLimiter")[0] == "rate_limit"
    assert categorise_middleware("validateBody")[0] == "validation"
    assert categorise_middleware("myCorsPolicy")[0] == "cors"
    assert categorise_middleware("csrfCheck")[0] == "csrf"
    assert categorise_middleware("somethingRandom")[0] == "other"


def test_standards_sync_from_file(tmp_path: Path, monkeypatch: object) -> None:
    snap_json = tmp_path / "opencre.json"
    snap_json.write_text('{"cres": [{"cre_id": "999-001", "name": "Test CRE", "links": []}]}', encoding="utf-8")
    res = runner.invoke(app, ["--repo", str(tmp_path), "standards", "sync", "--from-file", str(snap_json)])
    assert res.exit_code == 0
    std = StandardsStore.load(tmp_path, mode="synced")
    assert std.has_cre("999-001")

    # Mocked online fetch
    class _FakeResp:
        status_code = 200
        def json(self) -> dict[str, str]:
            return {"cre_id": "270-568"}

    class _FakeClient:
        def __init__(self, **kw: object) -> None: ...
        def __enter__(self) -> _FakeClient: return self
        def __exit__(self, *a: object) -> None: ...
        def get(self, url: str) -> _FakeResp: return _FakeResp()

    import httpx
    monkeypatch.setattr(httpx, "Client", _FakeClient)  # type: ignore[attr-defined]
    assert fetch_cre_online("270-568") == {"cre_id": "270-568"}

    # diff_runs on empty runs
    repo = tmp_path / "app2"
    shutil.copytree(FIXTURES / "react_express", repo)
    run_scan(repo, load_config(repo))
    d = diff_runs(repo, "run_a", "run_b")
    assert d == {"new": [], "fixed": [], "persistent": []}
