"""Strict Pydantic schema and loaders for ground-truth accuracy datasets."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from kavach.core.errors import ConfigError

EvaluatedRelation = Literal["INVOKES", "GUARDED_BY", "READS", "WRITES"]


class ExpectedEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fixture: str = Field(min_length=1)
    relation: EvaluatedRelation
    src_kind: str = Field(min_length=1)
    src_name: str = Field(min_length=1)
    src_file: str | None = None
    dst_kind: str = Field(min_length=1)
    dst_name: str = Field(min_length=1)
    dst_file: str | None = None


class ExpectedEdgesDataset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0.0"]
    edges: list[ExpectedEdge]


class ExpectedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fixture: str = Field(min_length=1)
    check_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: Literal["info", "low", "medium", "high", "critical"]
    file: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    endpoint: str | None = None
    description: str = Field(min_length=1)


class ExpectedFindingsDataset(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0.0"]
    findings: list[ExpectedFinding]


def load_expected_edges(path: Path) -> ExpectedEdgesDataset:
    if not path.is_file():
        raise ConfigError(f"Expected edges truth file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return ExpectedEdgesDataset.model_validate(raw)
    except (yaml.YAMLError, ValidationError) as exc:
        raise ConfigError(f"Malformed expected edges dataset {path}: {exc}") from exc


def load_expected_findings(path: Path) -> ExpectedFindingsDataset:
    if not path.is_file():
        raise ConfigError(f"Expected findings truth file not found: {path}")
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return ExpectedFindingsDataset.model_validate(raw)
    except (yaml.YAMLError, ValidationError) as exc:
        raise ConfigError(f"Malformed expected findings dataset {path}: {exc}") from exc
