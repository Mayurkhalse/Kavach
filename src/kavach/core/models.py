"""Core Pydantic data models for Kavach."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


class NodeKind(str, Enum):
    COMPONENT = "Component"
    HOOK = "Hook"
    PAGE = "Page"
    API_CLIENT = "ApiClient"
    API_CALL = "ApiCall"
    ENDPOINT = "Endpoint"
    HANDLER = "Handler"
    MIDDLEWARE = "Middleware"
    SERVICE = "Service"
    MODEL = "Model"
    DATA_STORE = "DataStore"
    QUEUE = "Queue"
    JOB = "Job"
    EXTERNAL_SERVICE = "ExternalService"
    ENV_VAR = "EnvVar"
    INFRA_UNIT = "InfraUnit"
    PACKAGE = "Package"
    FILE = "File"


class EdgeKind(str, Enum):
    IMPORTS = "IMPORTS"
    RENDERS = "RENDERS"
    USES_HOOK = "USES_HOOK"
    CALLS = "CALLS"
    MAKES_CALL = "MAKES_CALL"
    INVOKES = "INVOKES"
    HANDLED_BY = "HANDLED_BY"
    GUARDED_BY = "GUARDED_BY"
    READS = "READS"
    WRITES = "WRITES"
    PUBLISHES = "PUBLISHES"
    CONSUMES = "CONSUMES"
    CALLS_EXTERNAL = "CALLS_EXTERNAL"
    CONFIGURED_BY = "CONFIGURED_BY"
    RUNS_IN = "RUNS_IN"
    PROXIES_TO = "PROXIES_TO"
    DEPENDS_ON = "DEPENDS_ON"


Provenance = Literal["static", "config", "openapi", "agent", "runtime"]


class Evidence(BaseModel):
    file: str  # repo-relative, POSIX separators
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    snippet_sha256: str
    snippet: str | None = None


class Node(BaseModel):
    id: str
    kind: NodeKind
    name: str
    file: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    lang: str | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)


class Edge(BaseModel):
    id: str
    src: str
    dst: str
    kind: EdgeKind
    confidence: float = Field(ge=0.0, le=1.0)
    provenance: Provenance
    resolver: str
    evidence: list[Evidence] = Field(default_factory=list)
    attrs: dict[str, Any] = Field(default_factory=dict)


class Fact(BaseModel):
    kind: str
    file: str
    start_line: int
    end_line: int
    data: dict[str, Any] = Field(default_factory=dict)
    snippet_sha256: str = ""


class UnresolvedItem(BaseModel):
    id: str
    kind: str  # api_call | router_mount | dynamic_import | queue_name | middleware_category
    site: str
    hint: dict[str, Any] = Field(default_factory=dict)
    status: Literal["open", "resolved_agent", "dismissed"] = "open"
    resolution: dict[str, Any] | None = None


class SourceFile(BaseModel):
    relpath: str  # POSIX relative path
    abs_path: Path
    lang: str
    hash: str
    size: int


class ProjectContext(BaseModel):
    repo_root: Path
    name: str
    languages: set[str] = Field(default_factory=set)
    frameworks: set[str] = Field(default_factory=set)
    workspaces: list[str] = Field(default_factory=list)
    base_url_env: list[str] = Field(default_factory=list)
    client_wrappers: list[str] = Field(default_factory=list)
    proxies: list[dict[str, str]] = Field(default_factory=list)


class ScanSummary(BaseModel):
    scan_id: str
    files: dict[str, int]
    nodes: dict[str, int]
    edges: dict[str, dict[str, int]]
    unresolved: dict[str, int]
    coverage: dict[str, float]
    duration_ms: int


# Audit models
class Verdict(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    UNCERTAIN = "uncertain"
    NOT_APPLICABLE = "not_applicable"


Severity = Literal["info", "low", "medium", "high", "critical"]
Exploitability = Literal["theoretical", "plausible", "demonstrable_in_code", "demonstrated"]


class FindingSubmission(BaseModel):
    scope_nodes: list[str]
    title: str
    description: str
    severity_suggested: Severity
    exploitability: Exploitability
    evidence: list[Evidence]
    remediation: str
    confidence: float = Field(ge=0.0, le=1.0)


class NodeAssessment(BaseModel):
    node_id: str
    verdict: Verdict
    rationale: str
    evidence: list[Evidence] = Field(default_factory=list)


class TaskResult(BaseModel):
    task_id: str
    assessments: list[NodeAssessment]
    findings: list[FindingSubmission] = Field(default_factory=list)
    notes: str | None = None
    files_read: list[str] = Field(default_factory=list)


class AuditTask(BaseModel):
    task_id: str
    run_id: str
    check_id: str
    title: str
    standards: list[dict[str, Any]] = Field(default_factory=list)
    scope: dict[str, list[str]]
    precomputed: dict[str, Any] = Field(default_factory=dict)
    files_to_read: list[dict[str, Any]] = Field(default_factory=list)
    instructions: str
    evidence_rules: dict[str, Any] = Field(default_factory=dict)
    result_schema_ref: str = "kavach://schemas/audit-result.v1"
    attempts_remaining: int = 3
    task_type: Literal["audit", "verify"] = "audit"


class Finding(BaseModel):
    id: str
    run_id: str
    check_id: str
    title: str
    description: str
    severity: Severity
    severity_derivation: dict[str, Any] = Field(default_factory=dict)
    exploitability: Exploitability
    scope_nodes: list[str]
    evidence: list[Evidence]
    standards: list[dict[str, Any]] = Field(default_factory=list)
    remediation: str
    confidence: float
    verification_status: Literal["unverified", "confirmed", "refuted", "uncertain", "not_required"] = "not_required"
    verification_notes: str | None = None
    status: Literal["open", "dismissed"] = "open"
