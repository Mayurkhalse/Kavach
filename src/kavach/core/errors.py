"""Typed errors and CLI exit codes for Kavach."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    OK = 0
    ERROR = 1
    USAGE = 2
    VALIDATION_OR_GATE = 3
    STANDARDS_MISSING = 4
    GRAPH_MISSING = 5


class KavachError(Exception):
    """Base error with machine-readable code and CLI exit code."""

    code: str = "INTERNAL_ERROR"
    exit_code: int = ExitCode.ERROR

    def __init__(self, message: str, *, details: dict[str, object] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class NotScannedError(KavachError):
    code = "NOT_SCANNED"
    exit_code = ExitCode.GRAPH_MISSING


class UnknownNodeError(KavachError):
    code = "UNKNOWN_NODE"
    exit_code = ExitCode.ERROR


class ValidationFailedError(KavachError):
    code = "VALIDATION_FAILED"
    exit_code = ExitCode.VALIDATION_OR_GATE


class StandardsMissingError(KavachError):
    code = "STANDARDS_MISSING"
    exit_code = ExitCode.STANDARDS_MISSING


class BudgetExceededError(KavachError):
    code = "BUDGET_EXCEEDED"
    exit_code = ExitCode.ERROR


class ConfigError(KavachError):
    code = "CONFIG_ERROR"
    exit_code = ExitCode.USAGE


class PathGuardError(KavachError):
    code = "PATH_GUARD_ERROR"
    exit_code = ExitCode.USAGE
