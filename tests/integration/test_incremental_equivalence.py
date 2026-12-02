"""Integration test: incremental scan equivalence vs fresh full scan."""

from __future__ import annotations

import shutil
from pathlib import Path

from kavach.core.config import load_config
from kavach.core.scanner import run_scan
from kavach.graph.store import GraphStore

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _normalized_graph(db_path: Path) -> tuple[set[tuple[str, str, str, str]], set[tuple[str, str, str, float]]]:
    with GraphStore(db_path) as store:
        nodes = {
            (n.id, n.kind.value, n.name, n.file or "")
            for n in store.get_all_nodes()
        }
        edges = {
            (e.src, e.dst, e.kind.value, e.confidence)
            for e in store.get_all_edges()
        }
    return nodes, edges


def test_incremental_scan_matches_fresh_full_scan_after_edit(tmp_path: Path) -> None:
    inc_repo = tmp_path / "inc_repo"
    fresh_repo = tmp_path / "fresh_repo"
    shutil.copytree(FIXTURES / "react_express", inc_repo)

    cfg_inc = load_config(inc_repo)
    run_scan(inc_repo, cfg_inc, incremental=False)

    # Modify one backend route file by adding a new endpoint
    routes_file = inc_repo / "backend" / "routes" / "users.ts"
    original = routes_file.read_text(encoding="utf-8")
    modified = original + '\nfunction deleteUser(req, res) { res.json({ deleted: true }); }\nusersRouter.delete("/:id", requireAuth, deleteUser);\n'
    routes_file.write_text(modified, encoding="utf-8")

    # Copy modified source (without .kavach) to fresh_repo
    shutil.copytree(inc_repo, fresh_repo, ignore=shutil.ignore_patterns(".kavach"))

    # Incremental scan on inc_repo vs fresh full scan on fresh_repo
    inc_summary = run_scan(inc_repo, cfg_inc, incremental=True)
    assert inc_summary.files["indexed"] == 1
    assert inc_summary.files["reused"] == 3

    cfg_fresh = load_config(fresh_repo)
    run_scan(fresh_repo, cfg_fresh, incremental=False)

    inc_nodes, inc_edges = _normalized_graph(inc_repo / ".kavach" / "graph.sqlite")
    fresh_nodes, fresh_edges = _normalized_graph(fresh_repo / ".kavach" / "graph.sqlite")

    assert inc_nodes == fresh_nodes
    assert inc_edges == fresh_edges
