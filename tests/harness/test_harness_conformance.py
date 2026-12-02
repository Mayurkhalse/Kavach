"""Harness conformance tests (H1-H4) across Claude Code, Codex, Antigravity, and generic."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from tests.harness.simulators.base import HarnessProfile, SimulatedAgent

from kavach.agents.installer import install_agent_files, remove_agent_files

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.mark.harness_claude_code
def test_claude_code_installer_and_simulator(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(FIXTURES / "react_express", repo)
    install_agent_files(repo, agent="claude")

    assert (repo / "CLAUDE.md").is_file()
    assert (repo / ".claude" / "skills" / "kavach" / "SKILL.md").is_file()
    mcp_cfg = json.loads((repo / ".mcp.json").read_text(encoding="utf-8"))
    assert "kavach" in mcp_cfg["mcpServers"]

    prof = HarnessProfile.from_compat("claude-code")
    agent = SimulatedAgent(repo, prof)
    agent.start()
    assert "kavach_audit_plan" in agent.read_instructions()
    dbg = agent.run_debug_workflow()
    assert dbg.ok
    aud = agent.run_audit_workflow(profile="quick")
    assert aud.ok
    assert aud.report_path and Path(aud.report_path).is_file()
    agent.stop()


@pytest.mark.harness_codex
def test_codex_installer_and_simulator(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(FIXTURES / "react_express", repo)
    install_agent_files(repo, agent="codex")
    assert (repo / "AGENTS.md").is_file()

    prof = HarnessProfile.from_compat("codex")
    agent = SimulatedAgent(repo, prof)
    agent.start()
    assert agent.run_debug_workflow().ok
    agent.stop()


@pytest.mark.harness_antigravity
def test_antigravity_installer_and_simulator(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    shutil.copytree(FIXTURES / "react_express", repo)
    install_agent_files(repo, agent="antigravity")
    assert (repo / "AGENTS.md").is_file()
    assert (repo / ".agent" / "skills" / "kavach" / "SKILL.md").is_file()

    prof = HarnessProfile.from_compat("antigravity")
    agent = SimulatedAgent(repo, prof)
    agent.start()
    assert agent.run_debug_workflow().ok
    remove_agent_files(repo)
    assert "<!-- kavach:begin -->" not in (repo / "AGENTS.md").read_text(encoding="utf-8")
    agent.stop()
