"""Check catalog YAML loader and linter."""

from __future__ import annotations

from importlib import resources
from typing import Literal

import yaml
from pydantic import BaseModel, Field

from kavach.standards.store import StandardsStore


class AppliesTo(BaseModel):
    node_kind: str = "Endpoint"
    frameworks: list[str] = Field(default_factory=list)


class EvidenceRules(BaseModel):
    require_snippet: bool = True
    min_evidence_per_fail: int = 1
    allowed_files: str = "scope_plus_graph_neighbors"


class CheckDef(BaseModel):
    id: str
    title: str
    cre: list[str] = Field(default_factory=list)
    cwe: list[int] = Field(default_factory=list)
    owasp_top10_2025: list[str] = Field(default_factory=list)
    category: str
    detectable_by: Literal["static", "graph", "agent", "graph+agent", "runtime-only"] = "graph+agent"
    applies_to: AppliesTo = Field(default_factory=AppliesTo)
    precheck: str | None = None
    scope_strategy: Literal["per_endpoint", "per_endpoint_batch", "per_file", "whole_app"] = "per_endpoint_batch"
    batch_size: int = 10
    severity_default: Literal["info", "low", "medium", "high", "critical"] = "medium"
    severity_max: Literal["info", "low", "medium", "high", "critical"] = "critical"
    agent_prompt: str = ""
    evidence_rules: EvidenceRules = Field(default_factory=EvidenceRules)
    verification: Literal["none", "second_pass_on_fail", "always"] = "second_pass_on_fail"
    runtime_note: str | None = None
    tags: list[str] = Field(default_factory=list)


def load_catalog() -> list[CheckDef]:
    """Load all built-in YAML check definitions."""
    checks: list[CheckDef] = []
    catalog_root = resources.files("kavach.audit.catalog")
    for subdir in sorted(catalog_root.iterdir(), key=lambda p: p.name):
        if not subdir.is_dir():
            continue
        for item in sorted(subdir.iterdir(), key=lambda p: p.name):
            if item.name.endswith((".yaml", ".yml")):
                data = yaml.safe_load(item.read_text(encoding="utf-8"))
                if data:
                    checks.append(CheckDef.model_validate(data))
    return checks


def lint_catalog(checks: list[CheckDef], standards: StandardsStore) -> list[str]:
    """Validate check definitions against the pinned OpenCRE snapshot."""
    errors: list[str] = []
    seen_ids: set[str] = set()
    for c in checks:
        if c.id in seen_ids:
            errors.append(f"Duplicate check id: {c.id}")
        seen_ids.add(c.id)
        if not c.cre and not c.cwe:
            errors.append(f"{c.id}: at least one of 'cre' or 'cwe' is required")
        for cre_id in c.cre:
            if not standards.has_cre(cre_id):
                errors.append(f"{c.id}: CRE '{cre_id}' missing from pinned snapshot")
        if c.detectable_by == "runtime-only" and not c.runtime_note:
            errors.append(f"{c.id}: runtime-only check must include runtime_note")
    return errors
