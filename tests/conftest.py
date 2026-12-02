"""Shared pytest configuration (excludes real_harness unless KAVACH_SMOKE_HARNESS is set)."""

from __future__ import annotations

import os

import pytest


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if os.environ.get("KAVACH_SMOKE_HARNESS"):
        return
    skip_real = pytest.mark.skip(reason="real_harness excluded unless KAVACH_SMOKE_HARNESS is set")
    for item in items:
        if "real_harness" in item.keywords:
            item.add_marker(skip_real)
