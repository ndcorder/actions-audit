"""Shared test fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from actions_audit.parser import parse_workflow_string


@pytest.fixture
def parse_yaml():
    """Return a helper that parses a YAML string into a Workflow."""

    def _parse(yaml_str: str, path: str = "test.yml") -> object:
        return parse_workflow_string(yaml_str, Path(path))

    return _parse
