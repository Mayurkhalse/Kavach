"""Kavach Typer CLI (§12)."""

from __future__ import annotations

import json
import shutil
import sys
import webbrowser
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from kavach import __version__
from kavach.agents.installer import install_agent_files, remove_agent_files
from kavach.audit.catalog_loader import lint_catalog, load_catalog
from kavach.audit.coverage import compute_coverage
from kavach.audit.planner import next_tasks, plan_audit
from kavach.audit.report.builder import diff_runs, evaluate_gate, write_report
from kavach.audit.validator import submit_task_result
from kavach.bench.report import render_benchmark_json, render_benchmark_markdown, run_benchmark
from kavach.core.config import KavachConfig, default_kavach_toml, load_config
from kavach.core.errors import ExitCode, KavachError, NotScannedError
from kavach.core.logging import setup_logging
from kavach.core.scanner import run_scan
from kavach.graph.queries import impact as query_impact
from kavach.graph.queries import trace_paths, view_subgraph
from kavach.graph.store import GraphStore
from kavach.mcp.server import run_stdio_server
from kavach.render.dot import render_dot, render_graphml
from kavach.render.html_out import render_html
from kavach.render.json_out import render_json
from kavach.render.mermaid import render_mermaid
from kavach.standards.opencre_client import import_snapshot_from_file
from kavach.standards.store import StandardsStore

app = typer.Typer(name="kavach", help="Verified application coupling map & security audit CLI.", no_args_is_help=True)
unresolved_app = typer.Typer(help="Manage unresolved graph items.")
standards_app = typer.Typer(help="Inspect and sync OpenCRE standards snapshot.")
check_app = typer.Typer(help="Browse and lint security check catalog.")
audit_app = typer.Typer(help="Run and report standards-grounded security audits.")

app.add_typer(unresolved_app, name="unresolved")
app.add_typer(standards_app, name="standards")
app.add_typer(check_app, name="check")
app.add_typer(audit_app, name="audit")

console = Console()


@dataclass
class CLIState:
    repo: Path
    json_out: bool
    quiet: bool
    config: KavachConfig


def _get_state(ctx: typer.Context) -> CLIState:
    return ctx.obj


def _open_store(root: Path) -> GraphStore:
    db = root / ".kavach" / "graph.sqlite"
    if not db.is_file():
        raise NotScannedError("Graph not found. Run `kavach scan` first.")
    return GraphStore(db)


def _out_json(data: object) -> None:
    typer.echo(json.dumps(data, indent=2, default=str))


@app.callback()
def main(
    ctx: typer.Context,
    repo: Annotated[Path, typer.Option("--repo", help="Target repository path.")] = Path("."),
    json_out: Annotated[bool, typer.Option("--json", help="Emit machine-readable JSON.")] = False,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Suppress informational output.")] = False,
    verbose: Annotated[int, typer.Option("-v", count=True, help="Increase verbosity.")] = 0,
    config_path: Annotated[Path | None, typer.Option("--config", help="Path to kavach.toml.")] = None,
) -> None:
    resolved_repo = repo.resolve()
    setup_logging(verbose)
    try:
        cfg = load_config(resolved_repo, config_path=config_path)
    except KavachError as exc:
        typer.echo(f"Error [{exc.code}]: {exc.message}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc
    ctx.obj = CLIState(repo=resolved_repo, json_out=json_out, quiet=quiet, config=cfg)


@app.command()
def init(
    ctx: typer.Context,
    agent: Annotated[str, typer.Option("--agent", help="antigravity | codex | claude | all")] = "all",
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip confirmation.")] = False,
    remove: Annotated[bool, typer.Option("--remove", help="Remove Kavach blocks from agent files.")] = False,
) -> None:
    """Create `kavach.toml`, `.kavach/`, and install agent instructions/MCP config."""
    st = _get_state(ctx)
    if remove:
        reverted = remove_agent_files(st.repo)
        if st.json_out:
            _out_json({"removed_from": [str(p) for p in reverted]})
        else:
            console.print(f"Removed Kavach blocks from {len(reverted)} file(s).")
        return

    toml_path = st.repo / "kavach.toml"
    if not toml_path.exists():
        toml_path.write_text(default_kavach_toml(st.repo.name), encoding="utf-8")

    (st.repo / ".kavach").mkdir(parents=True, exist_ok=True)
    gi = st.repo / ".gitignore"
    if gi.is_file():
        gi_text = gi.read_text(encoding="utf-8")
        if ".kavach/" not in gi_text:
            gi.write_text(gi_text.rstrip() + "\n.kavach/\n", encoding="utf-8")

    written = install_agent_files(st.repo, agent=agent)
    if st.json_out:
        _out_json({"config": str(toml_path), "agent_files": [str(p) for p in written]})
    elif not st.quiet:
        console.print(f"[green]Initialized Kavach[/green] in {st.repo}")
        for p in written:
            console.print(f"  wrote {p.relative_to(st.repo)}")


@app.command()
def scan(
    ctx: typer.Context,
    full: Annotated[bool, typer.Option("--full", help="Force full re-extraction.")] = False,
) -> None:
    """Walk the repository, extract facts, resolve graph, and print summary."""
    st = _get_state(ctx)
    summary = run_scan(st.repo, st.config, incremental=not full)
    if st.json_out:
        _out_json(summary.model_dump())
    elif not st.quiet:
        console.print(
            f"[bold green]Scan complete[/bold green] ({summary.duration_ms} ms) — scan_id: [cyan]{summary.scan_id}[/cyan]"
        )
        console.print(
            f"Files: {summary.files['indexed']} indexed, {summary.files['reused']} reused, {summary.files['errors']} errors"
        )
        console.print(f"Nodes: {summary.nodes}")
        console.print(
            f"Coverage: UI calls linked {summary.coverage['ui_calls_linked_pct']}%, "
            f"Endpoints handled {summary.coverage['endpoints_with_handler_pct']}%"
        )


@app.command()
def graph(
    ctx: typer.Context,
    view: Annotated[str, typer.Option("--view", help="overview | ui-api | request-path | endpoint | impact")] = "overview",
    fmt: Annotated[str, typer.Option("--format", help="html | mermaid | json | dot | graphml")] = "html",
    focus: Annotated[str | None, typer.Option("--focus", help="Focus node ID.")] = None,
    out: Annotated[Path | None, typer.Option("--out", help="Output file path.")] = None,
    open_browser: Annotated[bool, typer.Option("--open", help="Open HTML in browser.")] = False,
) -> None:
    """Render a graph view in HTML, Mermaid, JSON, DOT, or GraphML."""
    st = _get_state(ctx)
    try:
        with _open_store(st.repo) as store:
            nodes, edges = view_subgraph(
                store, view=view, focus=focus, min_confidence=st.config.graph.min_confidence_display
            )
            if fmt == "mermaid":
                content = render_mermaid(nodes, edges, max_nodes=st.config.graph.mermaid_max_nodes)
            elif fmt == "json":
                content = render_json(store, nodes, edges, repo_name=st.config.project.name)
            elif fmt == "dot":
                content = render_dot(nodes, edges)
            elif fmt == "graphml":
                content = render_graphml(nodes, edges)
            else:
                content = render_html(
                    store,
                    nodes,
                    edges,
                    repo_name=st.config.project.name,
                    max_visible=st.config.graph.viewer_max_visible,
                )
    except KavachError as exc:
        typer.echo(f"Error [{exc.code}]: {exc.message}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc

    ext = {"mermaid": "mmd", "json": "json", "dot": "dot", "graphml": "graphml"}.get(fmt, "html")
    out_path = out or (st.repo / ".kavach" / "out" / f"graph.{ext}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(content, encoding="utf-8")

    if st.json_out:
        _out_json({"path": str(out_path), "nodes": len(nodes), "edges": len(edges)})
    elif fmt == "mermaid" and out is None:
        typer.echo(content)
    else:
        console.print(f"Wrote {out_path} ({len(nodes)} nodes, {len(edges)} edges)")

    if open_browser and fmt == "html":
        webbrowser.open(out_path.resolve().as_uri())


@app.command()
def trace(
    ctx: typer.Context,
    query: Annotated[str, typer.Argument(help="Node ID or search query.")],
    to_kind: Annotated[str | None, typer.Option("--to", help="Target node kind.")] = None,
    depth: Annotated[int, typer.Option("--depth", help="Max traversal depth.")] = 8,
    min_confidence: Annotated[float, typer.Option("--min-confidence")] = 0.0,
) -> None:
    """Trace request paths from a node or query."""
    st = _get_state(ctx)
    try:
        with _open_store(st.repo) as store:
            start = store.get_node(query)
            if start is None:
                cands = store.find_nodes(query, limit=1)
                if not cands:
                    typer.echo(f"No node matching '{query}'", err=True)
                    raise typer.Exit(code=ExitCode.ERROR)
                start = cands[0]
            paths = trace_paths(
                store, start.id, to_kind=to_kind, max_depth=depth, min_confidence=min_confidence
            )
    except KavachError as exc:
        typer.echo(f"Error [{exc.code}]: {exc.message}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc

    if st.json_out:
        _out_json({"from": start.id, "paths": paths})
        return
    if not paths:
        console.print(f"No paths found from [cyan]{start.id}[/cyan]")
        return
    for idx, p in enumerate(paths, start=1):
        chain = " -> ".join(f"{step['node']['kind']}:{step['node']['name']}" for step in p)
        console.print(f"[{idx}] {chain}")


@app.command()
def impact(
    ctx: typer.Context,
    node_id: Annotated[str, typer.Argument(help="Target node ID.")],
    depth: Annotated[int, typer.Option("--depth")] = 5,
) -> None:
    """Show reverse-dependency impact of a node."""
    st = _get_state(ctx)
    with _open_store(st.repo) as store:
        res = query_impact(store, node_id, depth=depth)
    if st.json_out:
        _out_json(res)
    else:
        console.print(f"Impact for [cyan]{node_id}[/cyan]: {res['total']} upstream node(s)")
        for kind, nodes in res["impacted_by_kind"].items():
            console.print(f"  {kind}: {[n['name'] for n in nodes]}")


@unresolved_app.command("list")
def unresolved_list(ctx: typer.Context, kind: str | None = None) -> None:
    st = _get_state(ctx)
    with _open_store(st.repo) as store:
        items = [u.model_dump() for u in store.get_unresolved(kind=kind)]
    if st.json_out:
        _out_json({"unresolved": items})
    else:
        for u in items:
            console.print(f"[yellow]{u['id']}[/yellow] ({u['kind']}) site={u['site']} hint={u['hint'].get('reason', '')}")


@standards_app.command("sync")
def standards_sync(
    ctx: typer.Context,
    from_file: Annotated[Path | None, typer.Option("--from-file", help="Import local OpenCRE JSON.")] = None,
) -> None:
    """Refresh OpenCRE snapshot and write `.kavach/standards.lock`."""
    st = _get_state(ctx)
    if from_file is not None:
        out = import_snapshot_from_file(from_file, st.repo)
        std = StandardsStore.load(st.repo, mode="synced")
        lock_path = std.write_lock(st.repo)
        if st.json_out:
            _out_json({"snapshot": str(out), "lock": str(lock_path), "cre_count": std.lock().cre_count})
        else:
            console.print(f"Synced {std.lock().cre_count} CREs to {out} (lock: {lock_path})")
        return
    std = StandardsStore.load(st.repo, mode=st.config.standards.mode)
    lock_path = std.write_lock(st.repo)
    if st.json_out:
        _out_json({"lock": str(lock_path), "cre_count": std.lock().cre_count})
    else:
        console.print(f"Wrote standards lock {lock_path} ({std.lock().cre_count} CREs)")


@standards_app.command("show")
def standards_show(ctx: typer.Context, query: str) -> None:
    """Look up CRE ID or search standard mappings."""
    st = _get_state(ctx)
    std = StandardsStore.load(st.repo, mode=st.config.standards.mode)
    if std.has_cre(query):
        cre = std.get_cre(query)
        if st.json_out:
            _out_json(cre.model_dump())
        else:
            console.print(f"[bold]{cre.cre_id}[/bold]: {cre.name}")
            for link in cre.links:
                console.print(f"  - {link.standard} {link.section_id} ({link.name or ''})")
        return
    matches = std.search(query)
    if st.json_out:
        _out_json({"matches": [m.model_dump() for m in matches]})
    else:
        for m in matches:
            console.print(f"{m.cre_id}: {m.name}")


@check_app.command("list")
def check_list(ctx: typer.Context) -> None:
    st = _get_state(ctx)
    checks = load_catalog()
    if st.json_out:
        _out_json({"checks": [c.model_dump() for c in checks]})
        return
    tbl = Table(title="Kavach Check Catalog")
    tbl.add_column("ID")
    tbl.add_column("Category")
    tbl.add_column("Severity")
    tbl.add_column("Title")
    for c in checks:
        tbl.add_row(c.id, c.category, c.severity_default, c.title)
    console.print(tbl)


@check_app.command("lint")
def check_lint(ctx: typer.Context) -> None:
    st = _get_state(ctx)
    std = StandardsStore.load(st.repo, mode=st.config.standards.mode)
    checks = load_catalog()
    errs = lint_catalog(checks, std)
    if st.json_out:
        _out_json({"ok": len(errs) == 0, "checked": len(checks), "errors": errs})
    elif errs:
        for e in errs:
            console.print(f"[red]{e}[/red]")
        raise typer.Exit(code=ExitCode.STANDARDS_MISSING)
    else:
        console.print(f"[green]All {len(checks)} checks passed lint.[/green]")


@audit_app.command("plan")
def audit_plan_cmd(
    ctx: typer.Context,
    profile: Annotated[str, typer.Option("--profile")] = "standard",
    max_tasks: Annotated[int | None, typer.Option("--max-tasks")] = None,
) -> None:
    st = _get_state(ctx)
    try:
        res = plan_audit(st.repo, st.config, profile=profile, max_tasks=max_tasks)
    except KavachError as exc:
        typer.echo(f"Error [{exc.code}]: {exc.message}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc
    if st.json_out:
        _out_json(res)
    else:
        console.print(
            f"Audit run [cyan]{res['run_id']}[/cyan] planned: "
            f"{res['endpoints']} endpoints, {res['tasks_total']} tasks, "
            f"{res['runtime_only_checks']} runtime-only (NOT_ASSESSED)"
        )


@audit_app.command("next")
def audit_next_cmd(
    ctx: typer.Context,
    run_id: Annotated[str, typer.Option("--run")],
    count: Annotated[int, typer.Option("--count")] = 1,
) -> None:
    st = _get_state(ctx)
    tasks = next_tasks(st.repo, run_id, count=count)
    _out_json({"tasks": [t.model_dump() for t in tasks]})


@audit_app.command("submit")
def audit_submit_cmd(
    ctx: typer.Context,
    task_id: Annotated[str, typer.Option("--task")],
    file: Annotated[Path, typer.Option("--file", help="Path to TaskResult JSON file.")],
) -> None:
    st = _get_state(ctx)
    raw = json.loads(file.read_text(encoding="utf-8"))
    res = submit_task_result(st.repo, st.config, task_id, raw)
    if st.json_out:
        _out_json(res)
    else:
        console.print(res)
    if not res.get("accepted"):
        raise typer.Exit(code=ExitCode.VALIDATION_OR_GATE)


@audit_app.command("status")
def audit_status_cmd(ctx: typer.Context, run_id: Annotated[str, typer.Option("--run")]) -> None:
    st = _get_state(ctx)
    with _open_store(st.repo) as store:
        cov = compute_coverage(store, run_id)
    if st.json_out:
        _out_json({"run_id": run_id, **cov})
    else:
        console.print(
            f"Run [cyan]{run_id}[/cyan]: {cov['tasks_completed']}/{cov['tasks_total']} tasks, "
            f"surface coverage {cov['surface_coverage_pct']}%"
        )


@audit_app.command("report")
def audit_report_cmd(
    ctx: typer.Context,
    run_id: Annotated[str, typer.Option("--run")],
    fmt: Annotated[str, typer.Option("--format")] = "md",
) -> None:
    st = _get_state(ctx)
    p, data = write_report(st.repo, run_id, fmt=fmt)
    if st.json_out:
        _out_json({"path": str(p), "summary": data["summary"], "coverage": data["coverage"]})
    else:
        console.print(f"Wrote report: {p}")


@audit_app.command("diff")
def audit_diff_cmd(ctx: typer.Context, run_a: str, run_b: str) -> None:
    st = _get_state(ctx)
    res = diff_runs(st.repo, run_a, run_b)
    _out_json(res)


@audit_app.command("gate")
def audit_gate_cmd(
    ctx: typer.Context,
    run_id: Annotated[str, typer.Option("--run")],
    fail_on: Annotated[str, typer.Option("--fail-on")] = "high",
    min_coverage: Annotated[float, typer.Option("--min-coverage")] = 70.0,
) -> None:
    st = _get_state(ctx)
    passed, reasons = evaluate_gate(st.repo, run_id, fail_on=fail_on, min_coverage=min_coverage)
    if st.json_out:
        _out_json({"passed": passed, "reasons": reasons})
    elif passed:
        console.print("[green]Audit gate PASSED.[/green]")
    else:
        console.print(f"[red]Audit gate FAILED:[/red] {'; '.join(reasons)}")
    if not passed:
        raise typer.Exit(code=ExitCode.VALIDATION_OR_GATE)


@app.command()
def serve(
    transport: Annotated[str, typer.Option("--transport")] = "stdio",
) -> None:
    """Run the Kavach MCP server (stdio)."""
    if transport != "stdio":
        typer.echo(f"Unsupported transport: {transport}", err=True)
        raise typer.Exit(code=ExitCode.USAGE)
    run_stdio_server()


@app.command()
def benchmark(
    ctx: typer.Context,
    fixtures: Annotated[Path, typer.Option("--fixtures", help="Fixtures root directory.")] = Path("tests/fixtures"),
    truth: Annotated[Path | None, typer.Option("--truth", help="Ground-truth YAML directory.")] = None,
    out_json: Annotated[Path | None, typer.Option("--out-json", help="Write JSON accuracy report.")] = None,
    out_md: Annotated[Path | None, typer.Option("--out-md", help="Write Markdown accuracy report.")] = None,
    gate: Annotated[bool, typer.Option("--gate", help="Exit non-zero if any §15.3 gate fails.")] = False,
) -> None:
    """Run deterministic ground-truth accuracy & security benchmark."""
    st = _get_state(ctx)
    report = run_benchmark(fixtures_root=fixtures.resolve(), truth_dir=truth.resolve() if truth else None)
    j_str = render_benchmark_json(report)
    m_str = render_benchmark_markdown(report)

    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(j_str + "\n", encoding="utf-8")
    if out_md is not None:
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(m_str, encoding="utf-8")

    if st.json_out:
        typer.echo(j_str)
    elif not st.quiet:
        console.print(m_str)

    if gate and not report.passed:
        raise typer.Exit(code=ExitCode.VALIDATION_OR_GATE)


@app.command()
def doctor(ctx: typer.Context) -> None:
    """Check Python environment, config, OpenCRE snapshot, and optional scanners."""
    st = _get_state(ctx)
    std = StandardsStore.load(st.repo, mode=st.config.standards.mode)
    checks = load_catalog()
    lint_errs = lint_catalog(checks, std)
    scanners = {tool: shutil.which(tool) is not None for tool in ("semgrep", "gitleaks", "osv-scanner")}
    report = {
        "kavach_version": __version__,
        "python": sys.version.split()[0],
        "repo": str(st.repo),
        "graph_exists": (st.repo / ".kavach" / "graph.sqlite").is_file(),
        "standards_cre_count": std.lock().cre_count,
        "catalog_lint_errors": lint_errs,
        "optional_scanners": scanners,
    }
    if st.json_out:
        _out_json(report)
    else:
        console.print(f"Kavach {__version__} | Python {report['python']}")
        console.print(f"OpenCRE snapshot: {report['standards_cre_count']} CREs | Lint errors: {len(lint_errs)}")
        console.print(f"Graph DB present: {report['graph_exists']}")
        console.print(f"Optional scanners: {scanners}")


@app.command()
def clean(
    ctx: typer.Context,
    all_files: Annotated[bool, typer.Option("--all", help="Remove entire .kavach/ directory.")] = False,
) -> None:
    """Remove `.kavach/` artifacts."""
    st = _get_state(ctx)
    kdir = st.repo / ".kavach"
    if not kdir.exists():
        return
    if all_files:
        shutil.rmtree(kdir)
        console.print("Removed .kavach/")
    else:
        out_dir = kdir / "out"
        if out_dir.exists():
            shutil.rmtree(out_dir)
            console.print("Removed .kavach/out/")
