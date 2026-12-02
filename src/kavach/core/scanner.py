"""Scan pipeline orchestrator (Discovery -> Extract -> Resolve -> Persist)."""

from __future__ import annotations

import logging
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

from kavach.core.config import KavachConfig
from kavach.core.discovery import discover_repo
from kavach.core.models import Fact, NodeKind, ScanSummary
from kavach.extractors.base import combined_extractor_version, get_extractors
from kavach.graph.store import GraphStore
from kavach.resolvers.pipeline import resolve_facts

logger = logging.getLogger(__name__)


def run_scan(
    repo_root: Path,
    config: KavachConfig,
    *,
    incremental: bool = True,
) -> ScanSummary:
    """Execute a full or incremental scan on `repo_root` and persist to `.kavach/graph.sqlite`."""
    t0 = time.perf_counter()
    db_path = repo_root / ".kavach" / "graph.sqlite"
    files, ctx = discover_repo(repo_root, config)
    extractors = get_extractors()
    ext_ver = combined_extractor_version(extractors)

    indexed_count = 0
    reused_count = 0
    error_count = 0

    with GraphStore(db_path) as store:
        prev_files = store.get_indexed_files() if incremental else {}
        current_paths = {f.relpath for f in files}

        # Delete removed files (facts cascade-delete)
        for old_path in set(prev_files.keys()) - current_paths:
            store.delete_file(old_path)

        # Extract changed or new files
        for sf in files:
            prev = prev_files.get(sf.relpath)
            if incremental and prev == (sf.hash, ext_ver):
                reused_count += 1
                continue

            file_facts: list[Fact] = []
            for ext in extractors:
                if ext.applies(sf, ctx):
                    try:
                        file_facts.extend(ext.extract(sf, ctx))
                    except Exception as exc:  # noqa: BLE001
                        error_count += 1
                        logger.warning("Extractor %s failed on %s: %s", ext.id, sf.relpath, exc)

            store.upsert_file(sf.relpath, sf.lang, sf.hash, sf.size, ext_ver)
            store.replace_facts_for_file(sf.relpath, file_facts)
            indexed_count += 1

        # Re-resolve over all facts
        all_facts = store.get_all_facts()
        gb = resolve_facts(all_facts, ctx, config)

        store.clear_graph()
        store.upsert_nodes(list(gb.nodes.values()))
        store.upsert_edges(list(gb.edges.values()))
        store.upsert_unresolved(list(gb.unresolved.values()))

        scan_id = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") + "-" + uuid.uuid4().hex[:6]
        store.set_meta("scan_id", scan_id)
        store.set_meta("frameworks", ",".join(sorted(ctx.frameworks)))
        store.commit()

        counts = store.counts_summary()

    # Coverage metrics
    api_calls = [n for n in gb.nodes.values() if n.kind == NodeKind.API_CALL]
    linked_calls = {e.src for e in gb.edges.values() if e.kind.value == "INVOKES"}
    ui_linked_pct = round(100.0 * len(linked_calls) / len(api_calls), 1) if api_calls else 100.0

    endpoints = [n for n in gb.nodes.values() if n.kind == NodeKind.ENDPOINT]
    handled_eps = {e.src for e in gb.edges.values() if e.kind.value == "HANDLED_BY"}
    ep_handled_pct = round(100.0 * len(handled_eps) / len(endpoints), 1) if endpoints else 100.0

    duration_ms = int((time.perf_counter() - t0) * 1000)
    return ScanSummary(
        scan_id=scan_id,
        files={"indexed": indexed_count, "reused": reused_count, "errors": error_count},
        nodes=counts["nodes"],
        edges=counts["edges"],
        unresolved=counts["unresolved"],
        coverage={
            "ui_calls_linked_pct": ui_linked_pct,
            "endpoints_with_handler_pct": ep_handled_pct,
        },
        duration_ms=duration_ms,
    )
