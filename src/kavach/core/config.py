"""Configuration loading and validation (`kavach.toml` + `KAVACH_*` env vars)."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from kavach.core.errors import ConfigError


class ProjectConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = "app"
    stacks: list[str] = Field(default_factory=lambda: ["auto"])


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    exclude: list[str] = Field(
        default_factory=lambda: ["**/*.test.*", "**/__tests__/**", "storybook-static/**"]
    )
    max_file_bytes: int = 1_000_000
    data_access_depth: int = 3
    workers: int = 0


class GraphConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    min_confidence_display: float = 0.5
    mermaid_max_nodes: int = 150
    viewer_max_visible: int = 2000


class ProxyRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    from_prefix: str = Field(alias="from")
    to: str

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class ApiConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base_url_env: list[str] = Field(
        default_factory=lambda: ["NEXT_PUBLIC_API_URL", "VITE_API_URL", "REACT_APP_API_URL"]
    )
    client_wrappers: list[str] = Field(default_factory=list)
    proxies: list[ProxyRule] = Field(default_factory=list)


class AuditGateConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fail_on: Literal["info", "low", "medium", "high", "critical"] = "high"
    min_coverage: float = 70.0


class CustomProfileConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    include_tags: list[str] = Field(default_factory=list)
    exclude_tags: list[str] = Field(default_factory=list)
    include_checks: list[str] = Field(default_factory=list)
    exclude_checks: list[str] = Field(default_factory=list)


class AuditConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: str = "standard"
    max_attempts: int = 3
    max_tasks: int = 0
    sensitive_models: list[str] = Field(default_factory=lambda: ["User", "Payment", "Token"])
    public_endpoints: list[str] = Field(default_factory=list)
    gate: AuditGateConfig = Field(default_factory=AuditGateConfig)
    profiles: dict[str, CustomProfileConfig] = Field(default_factory=dict)


class StandardsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: Literal["bundled", "synced"] = "bundled"
    asvs_version: str = "5.0.0"
    asvs_levels_file: str = ""


class McpConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_response_chars: int = 20000


class PrivacyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    store_snippets: bool = True
    max_snippet_chars: int = 400
    mask_secret_like: bool = True


class KavachConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project: ProjectConfig = Field(default_factory=ProjectConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    graph: GraphConfig = Field(default_factory=GraphConfig)
    api: ApiConfig = Field(default_factory=ApiConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    standards: StandardsConfig = Field(default_factory=StandardsConfig)
    mcp: McpConfig = Field(default_factory=McpConfig)
    privacy: PrivacyConfig = Field(default_factory=PrivacyConfig)


def _apply_env_overrides(data: dict[str, Any]) -> dict[str, Any]:
    """Apply KAVACH_<SECTION>__<KEY> or simple KAVACH_* overrides."""
    for env_key, env_val in os.environ.items():
        if not env_key.startswith("KAVACH_"):
            continue
        rest = env_key[len("KAVACH_") :].lower()
        if "__" in rest:
            section, key = rest.split("__", 1)
            sec_dict = data.setdefault(section, {})
            if isinstance(sec_dict, dict):
                sec_dict[key] = _coerce_env_value(env_val)
    return data


def _coerce_env_value(val: str) -> Any:
    lower = val.lower()
    if lower in ("true", "1", "yes"):
        return True
    if lower in ("false", "0", "no"):
        return False
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        pass
    return val


def load_config(repo_root: Path, config_path: Path | None = None) -> KavachConfig:
    """Load kavach.toml if present, apply env overrides, and validate strictly."""
    target = config_path or (repo_root / "kavach.toml")
    raw: dict[str, Any] = {}
    if target.exists():
        try:
            with target.open("rb") as f:
                raw = tomllib.load(f)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Invalid TOML in {target}: {exc}") from exc
    elif config_path is not None:
        raise ConfigError(f"Config file not found: {config_path}")

    raw = _apply_env_overrides(raw)
    if "project" not in raw:
        raw["project"] = {"name": repo_root.name}
    elif "name" not in raw["project"]:
        raw["project"]["name"] = repo_root.name

    try:
        return KavachConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(f"Invalid configuration: {exc}") from exc


def default_kavach_toml(project_name: str) -> str:
    """Generate a clean default kavach.toml string."""
    return f"""[project]
name = "{project_name}"
stacks = ["auto"]

[scan]
exclude = ["**/*.test.*", "**/__tests__/**", "storybook-static/**"]
max_file_bytes = 1000000
data_access_depth = 3
workers = 0

[graph]
min_confidence_display = 0.5
mermaid_max_nodes = 150
viewer_max_visible = 2000

[api]
base_url_env = ["NEXT_PUBLIC_API_URL", "VITE_API_URL"]
client_wrappers = []

[audit]
profile = "standard"
max_attempts = 3
max_tasks = 0
sensitive_models = ["User", "Payment", "Token"]
public_endpoints = ["GET:/health", "POST:/auth/login"]

[audit.gate]
fail_on = "high"
min_coverage = 70

[standards]
mode = "bundled"
asvs_version = "5.0.0"
asvs_levels_file = ""

[mcp]
max_response_chars = 20000

[privacy]
store_snippets = true
max_snippet_chars = 400
mask_secret_like = true
"""
