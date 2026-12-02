"""Deterministic graph- and fact-based prechecks (§10.5)."""

from __future__ import annotations

from typing import Any

from kavach.core.models import EdgeKind, NodeKind
from kavach.graph.store import GraphStore


def run_precheck(name: str | None, store: GraphStore) -> dict[str, Any]:
    """Run a named deterministic precheck and return structured candidate facts."""
    if not name:
        return {"candidates": []}

    endpoints = store.get_all_nodes(NodeKind.ENDPOINT)
    all_facts = store.get_all_facts()
    sec_signals = [f for f in all_facts if f.kind == "sec.signal"]

    if name == "endpoints_without_authn":
        cands = [
            {
                "node_id": ep.id,
                "name": ep.name,
                "file": ep.file,
                "lines": [ep.start_line, ep.end_line],
                "public_candidate": ep.attrs.get("public_candidate", True),
                "intentionally_public": ep.attrs.get("intentionally_public", False),
            }
            for ep in endpoints
            if ep.attrs.get("public_candidate", True)
        ]
        return {"candidates": cands, "hard_fact": "no_authn_middleware"}

    if name == "write_endpoints_without_authz":
        cands = []
        for ep in endpoints:
            method = ep.attrs.get("method", "GET")
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                mws = store.get_edges_from(ep.id, kind=EdgeKind.GUARDED_BY.value)
                has_authz = any(e.attrs.get("category") == "authz" for e in mws)
                if not has_authz:
                    cands.append({"node_id": ep.id, "name": ep.name, "file": ep.file, "lines": [ep.start_line, ep.end_line]})
        return {"candidates": cands, "hard_fact": "no_authz_middleware"}

    if name == "idor_candidates":
        cands = []
        for ep in endpoints:
            if ep.attrs.get("params"):
                cands.append({
                    "node_id": ep.id,
                    "name": ep.name,
                    "params": ep.attrs["params"],
                    "file": ep.file,
                    "lines": [ep.start_line, ep.end_line],
                })
        return {"candidates": cands}

    if name == "unprotected_admin_paths":
        admin_words = ("admin", "internal", "debug", "actuator")
        cands = [
            {"node_id": ep.id, "name": ep.name, "file": ep.file, "lines": [ep.start_line, ep.end_line]}
            for ep in endpoints
            if any(w in ep.attrs.get("path", "").lower() for w in admin_words)
            and ep.attrs.get("public_candidate", True)
        ]
        return {"candidates": cands, "hard_fact": "admin_path_without_authn"}

    if name == "jwt_misuse":
        cands = [
            {"file": f.file, "lines": [f.start_line, f.end_line], "signal": f.data}
            for f in sec_signals
            if f.data.get("kind") == "jwt_decode_no_verify"
        ]
        return {"candidates": cands}

    if name == "input_to_sink_paths":
        sink_kinds = {"raw_sql_interpolation", "command_exec", "eval_use"}
        cands = [
            {"file": f.file, "lines": [f.start_line, f.end_line], "signal": f.data}
            for f in sec_signals
            if f.data.get("kind") in sink_kinds
        ]
        return {"candidates": cands}

    if name == "secrets_candidates":
        cands = [
            {"file": f.file, "lines": [f.start_line, f.end_line], "signal": f.data}
            for f in sec_signals
            if f.data.get("kind") == "hardcoded_secret_candidate"
        ]
        return {"candidates": cands}

    if name == "cors_csrf_config":
        cands = [
            {"file": f.file, "lines": [f.start_line, f.end_line], "signal": f.data}
            for f in sec_signals
            if f.data.get("kind") == "cors_wildcard"
        ]
        return {"candidates": cands}

    if name == "debug_and_error_exposure":
        cands = [
            {"file": f.file, "lines": [f.start_line, f.end_line], "signal": f.data}
            for f in sec_signals
            if f.data.get("kind") == "debug_true"
        ]
        return {"candidates": cands}

    if name == "endpoints_without_rate_limit":
        cands = []
        for ep in endpoints:
            mws = store.get_edges_from(ep.id, kind=EdgeKind.GUARDED_BY.value)
            if not any(e.attrs.get("category") == "rate_limit" for e in mws):
                cands.append({"node_id": ep.id, "name": ep.name})
        return {"candidates": cands}

    if name == "unbounded_operations":
        cands = [
            {"node_id": ep.id, "name": ep.name, "file": ep.file}
            for ep in endpoints
            if ep.attrs.get("method") == "GET" and not ep.attrs.get("params")
        ]
        return {"candidates": cands}

    if name == "outbound_without_timeout":
        cands = [
            {"file": f.file, "lines": [f.start_line, f.end_line], "data": f.data}
            for f in all_facts
            if f.kind == "ext.outbound_call" and not f.data.get("has_timeout", False)
        ]
        return {"candidates": cands}

    return {"candidates": []}
