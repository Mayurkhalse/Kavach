"""Harness simulator contract (H4 & H5, §15.15)."""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kavach.core.models import Evidence, NodeAssessment, TaskResult, Verdict
from kavach.mcp.server import create_mcp_server
from kavach.parsing.snippets import make_evidence


@dataclass
class HarnessProfile:
    name: str
    tool_prefix: str = ""
    max_tool_result_bytes: int = 20000
    config_files: list[str] = field(default_factory=list)
    strict: bool = True

    @classmethod
    def from_compat(cls, name: str, compat_path: Path | None = None) -> HarnessProfile:
        path = compat_path or Path("HARNESS_COMPAT.toml")
        if not path.is_file():
            return cls(name=name)
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        entry = data.get(name, {})
        return cls(
            name=name,
            tool_prefix=str(entry.get("tool_prefix", "")),
            max_tool_result_bytes=int(entry.get("max_tool_result_bytes", 20000) or 20000),
            config_files=list(entry.get("config_files", ["AGENTS.md"])),
            strict=bool(entry.get("strict", True)),
        )


@dataclass
class ToolResult:
    ok: bool
    raw: str
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class WorkflowResult:
    ok: bool
    run_id: str | None = None
    tasks_submitted: int = 0
    report_path: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


class SimulatedAgent:
    """Scripted MCP client executing against Kavach's MCPServer for a given HarnessProfile."""

    def __init__(self, project_dir: Path, harness_profile: HarnessProfile) -> None:
        self.project_dir = project_dir
        self.profile = harness_profile
        self._mcp: Any = None

    def start(self) -> None:
        self._mcp = create_mcp_server(repo_root=self.project_dir)

    def stop(self) -> None:
        self._mcp = None

    def call(self, tool: str, args: dict[str, Any] | None = None) -> ToolResult:
        if self._mcp is None:
            raise RuntimeError("SimulatedAgent not started")
        bare = tool
        if self.profile.tool_prefix and tool.startswith(self.profile.tool_prefix):
            bare = tool[len(self.profile.tool_prefix) :]
        tool_obj = self._mcp._tool_manager._tools.get(bare)
        if tool_obj is None:
            return ToolResult(ok=False, raw=f"Unknown tool: {bare}", data={"error": "UNKNOWN_TOOL"})
        try:
            raw = tool_obj.fn(**(args or {}))
            parsed = json.loads(raw) if raw.startswith(("{", "[")) else {"text": raw}
            return ToolResult(ok=True, raw=raw, data=parsed)
        except Exception as exc:  # noqa: BLE001
            return ToolResult(ok=False, raw=str(exc), data={"error": str(exc)})

    def read_instructions(self) -> str:
        chunks: list[str] = []
        for rel in self.profile.config_files:
            p = self.project_dir / rel
            if p.is_file():
                chunks.append(p.read_text(encoding="utf-8"))
        return "\n".join(chunks)

    def run_debug_workflow(self) -> WorkflowResult:
        scan = self.call("kavach_scan")
        if not scan.ok:
            return WorkflowResult(ok=False, details=scan.data)
        summary = self.call("kavach_graph_summary")
        found = self.call("kavach_find_node", {"query": "users"})
        return WorkflowResult(
            ok=summary.ok and found.ok,
            details={"scan": scan.data, "summary": summary.data, "found": found.data},
        )

    def run_audit_workflow(self, profile: str = "quick") -> WorkflowResult:
        self.call("kavach_scan")
        plan = self.call("kavach_audit_plan", {"profile": profile})
        if not plan.ok:
            return WorkflowResult(ok=False, details=plan.data)
        run_id = plan.data["run_id"]
        submitted = 0

        while True:
            nxt = self.call("kavach_audit_next", {"run_id": run_id, "count": 1})
            tasks = nxt.data.get("tasks", [])
            if not tasks:
                break
            t = tasks[0]
            if t.get("task_type") == "verify":
                break
            scope_nodes = t["scope"]["nodes"]
            files = [f["file"] for f in t.get("files_to_read", []) if "file" in f]
            ev_list: list[Evidence] = []
            if files and (self.project_dir / files[0]).is_file():
                ev_list.append(make_evidence(self.project_dir, files[0], 1, 1))
            res = TaskResult(
                task_id=t["task_id"],
                assessments=[
                    NodeAssessment(
                        node_id=nid,
                        verdict=Verdict.PASS,
                        rationale="Verified in source during simulated workflow",
                        evidence=ev_list,
                    )
                    for nid in scope_nodes
                ],
                findings=[],
                files_read=files,
            )
            sub = self.call("kavach_audit_submit", {"task_id": t["task_id"], "result": res.model_dump()})
            if sub.data.get("accepted"):
                submitted += 1
            else:
                break

        rep = self.call("kavach_audit_report", {"run_id": run_id, "format": "md"})
        return WorkflowResult(
            ok=rep.ok,
            run_id=run_id,
            tasks_submitted=submitted,
            report_path=rep.data.get("path"),
            details=rep.data,
        )
