"""Audit report builders (Markdown, HTML, JSON, SARIF 2.1.0), diff, and CI gate (§10.13)."""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kavach import __version__
from kavach.audit.coverage import compute_coverage
from kavach.audit.resilience import build_resilience_matrix
from kavach.core.models import Finding, NodeKind
from kavach.graph.store import GraphStore

_DISCLAIMER = (
    "This is a source and configuration review; it is not a load test, penetration test, "
    "or guarantee of security or availability. Items requiring runtime observation are listed as NOT_ASSESSED."
)

_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def build_report_data(repo_root: Path, run_id: str) -> dict[str, Any]:
    db_path = repo_root / ".kavach" / "graph.sqlite"
    with GraphStore(db_path) as store:
        run_row = store.conn.execute("SELECT * FROM audit_runs WHERE id=?", (run_id,)).fetchone()
        if run_row is None:
            raise ValueError(f"Unknown audit run: {run_id}")

        frows = store.conn.execute("SELECT data FROM findings WHERE run_id=?", (run_id,)).fetchall()
        all_findings = [Finding.model_validate_json(r["data"]) for r in frows]
        open_findings = sorted(
            [f for f in all_findings if f.status == "open"],
            key=lambda f: _SEV_ORDER.get(f.severity, 0),
            reverse=True,
        )
        dismissed_findings = [f for f in all_findings if f.status == "dismissed"]

        endpoints = store.get_all_nodes(NodeKind.ENDPOINT)
        public_eps = [e for e in endpoints if e.attrs.get("public_candidate", True)]
        cov = compute_coverage(store, run_id)
        matrix = build_resilience_matrix(store)

        sev_counts = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
        for f in open_findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

        return {
            "run_id": run_id,
            "repo": repo_root.name,
            "kavach_version": __version__,
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "profile": run_row["profile"],
            "standards_lock": run_row["standards_lock"],
            "graph_scan_id": run_row["graph_scan_id"],
            "disclaimer": _DISCLAIMER,
            "summary": {
                "severity_counts": sev_counts,
                "open_findings": len(open_findings),
                "dismissed_findings": len(dismissed_findings),
                "endpoints_total": len(endpoints),
                "public_candidate_endpoints": len(public_eps),
            },
            "coverage": cov,
            "resilience_matrix": matrix,
            "findings": [f.model_dump() for f in open_findings],
            "dismissed": [f.model_dump() for f in dismissed_findings],
        }


def render_report_md(data: dict[str, Any]) -> str:
    lines = [
        f"# Kavach Security Audit Report — {data['repo']}",
        "",
        f"- **Run ID:** `{data['run_id']}`",
        f"- **Profile:** `{data['profile']}`",
        f"- **Graph Scan ID:** `{data['graph_scan_id']}`",
        f"- **Standards Lock:** `{data['standards_lock'][:12]}`",
        f"- **Kavach Version:** `{data['kavach_version']}`",
        f"- **Date:** {data['generated_at']}",
        "",
        f"> **Disclaimer:** {data['disclaimer']}",
        "",
        "## Executive Summary",
        "",
        f"- **Open findings:** {data['summary']['open_findings']} "
        f"(Critical: {data['summary']['severity_counts']['critical']}, "
        f"High: {data['summary']['severity_counts']['high']}, "
        f"Medium: {data['summary']['severity_counts']['medium']}, "
        f"Low: {data['summary']['severity_counts']['low']})",
        f"- **Attack surface:** {data['summary']['endpoints_total']} endpoints "
        f"({data['summary']['public_candidate_endpoints']} public candidates)",
        f"- **Surface coverage:** {data['coverage']['surface_coverage_pct']}% "
        f"({data['coverage']['assessed_nodes']}/{data['coverage']['in_scope_nodes']} nodes)",
        f"- **Evidence integrity:** {data['coverage']['evidence_integrity_pct']}%",
        "",
        "## Findings",
        "",
    ]
    if not data["findings"]:
        lines.append("_No open findings._\n")
    for f in data["findings"]:
        lines.append(f"### [{f['severity'].upper()}] {f['title']} (`{f['id']}`)")
        lines.append(f"- **Check:** `{f['check_id']}` | **Verification:** `{f['verification_status']}` | **Confidence:** {f['confidence']}")
        lines.append(f"- **Description:** {f['description']}")
        stds = ", ".join(f"{s['standard']} {s['section_id']}" for s in f.get("standards", [])[:5])
        if stds:
            lines.append(f"- **Standards (via OpenCRE):** {stds}")
        for ev in f.get("evidence", []):
            lines.append(f"- **Evidence:** `{ev['file']}:{ev['start_line']}-{ev['end_line']}` (`{ev['snippet_sha256'][:12]}`)")
            if ev.get("snippet"):
                lines.append(f"  ```\n  {ev['snippet']}\n  ```")
        lines.append(f"- **Remediation:** {f['remediation']}")
        lines.append("")

    lines.extend([
        "## Resilience Posture Matrix",
        "",
        "| Attack Class | Posture | Source Indicators | Runtime (NOT_ASSESSED) |",
        "|---|---|---|---|",
    ])
    for row in data["resilience_matrix"]:
        lines.append(
            f"| {row['attack_class']} | `{row['posture']}` | {row['source_indicators']} | {row['runtime_not_assessed']} |"
        )

    lines.extend(["", "## Not Assessed Appendix", ""])
    for na in data["coverage"]["not_assessed"]:
        lines.append(f"- `{na.get('check_id')}`: **{na.get('reason')}** {na.get('note', '')}")

    if data["dismissed"]:
        lines.extend(["", "## Dismissed After Verification", ""])
        for d in data["dismissed"]:
            lines.append(f"- `{d['id']}` ({d['title']}): {d.get('verification_notes', '')}")

    return "\n".join(lines)


def render_report_html(data: dict[str, Any]) -> str:
    md = render_report_md(data)
    escaped = html.escape(md)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"/>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';"/>
<title>Kavach Audit Report — {html.escape(data['repo'])}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:32px auto;padding:0 16px;background:#0f172a;color:#f1f5f9}}pre{{white-space:pre-wrap;background:#1e293b;padding:16px;border-radius:8px;border:1px solid #334155}}</style>
</head><body><pre>{escaped}</pre></body></html>"""


def render_report_sarif(data: dict[str, Any]) -> str:
    results = []
    for f in data["findings"]:
        level = "error" if f["severity"] in ("critical", "high") else ("warning" if f["severity"] == "medium" else "note")
        locs = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": ev["file"]},
                    "region": {"startLine": ev["start_line"], "endLine": ev["end_line"]},
                }
            }
            for ev in f.get("evidence", [])
        ]
        results.append(
            {
                "ruleId": f["check_id"],
                "level": level,
                "message": {"text": f"{f['title']}: {f['description']}"},
                "locations": locs,
            }
        )
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Kavach", "version": data["kavach_version"]}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def write_report(repo_root: Path, run_id: str, fmt: str = "md") -> tuple[Path, dict[str, Any]]:
    data = build_report_data(repo_root, run_id)
    out_dir = repo_root / ".kavach" / "out" / "audit" / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        p = out_dir / "report.json"
        p.write_text(json.dumps(data, indent=2), encoding="utf-8")
    elif fmt == "html":
        p = out_dir / "report.html"
        p.write_text(render_report_html(data), encoding="utf-8")
    elif fmt == "sarif":
        p = out_dir / "report.sarif"
        p.write_text(render_report_sarif(data), encoding="utf-8")
    else:
        p = out_dir / "report.md"
        p.write_text(render_report_md(data), encoding="utf-8")
    return p, data


def diff_runs(repo_root: Path, run_a: str, run_b: str) -> dict[str, Any]:
    db_path = repo_root / ".kavach" / "graph.sqlite"
    with GraphStore(db_path) as store:
        fa = {
            r["id"]: json.loads(r["data"])
            for r in store.conn.execute("SELECT id, data FROM findings WHERE run_id=?", (run_a,)).fetchall()
        }
        fb = {
            r["id"]: json.loads(r["data"])
            for r in store.conn.execute("SELECT id, data FROM findings WHERE run_id=?", (run_b,)).fetchall()
        }
    return {
        "new": [fb[k] for k in sorted(set(fb) - set(fa))],
        "fixed": [fa[k] for k in sorted(set(fa) - set(fb))],
        "persistent": [fb[k] for k in sorted(set(fa) & set(fb))],
    }


def evaluate_gate(
    repo_root: Path,
    run_id: str,
    *,
    fail_on: str = "high",
    min_coverage: float = 70.0,
) -> tuple[bool, list[str]]:
    data = build_report_data(repo_root, run_id)
    reasons: list[str] = []
    thresh = _SEV_ORDER.get(fail_on, 3)
    breaching = [f for f in data["findings"] if _SEV_ORDER.get(f["severity"], 0) >= thresh]
    if breaching:
        reasons.append(f"{len(breaching)} finding(s) at severity >= {fail_on}")
    cov_pct = data["coverage"]["surface_coverage_pct"]
    if cov_pct < min_coverage:
        reasons.append(f"Surface coverage {cov_pct}% < {min_coverage}%")
    return len(reasons) == 0, reasons
