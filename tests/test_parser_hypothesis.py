"""Property-based tests for the parser using hypothesis."""

from __future__ import annotations

from pathlib import Path

import yaml
from hypothesis import given, settings
from hypothesis import strategies as st

from actions_audit.models import ActionRef
from actions_audit.parser import parse_workflow_string


@settings(max_examples=200)
@given(st.text(max_size=500))
def test_parser_never_crashes_on_random_input(raw: str) -> None:
    """Parser should return a Workflow or raise a clean error, never crash."""
    try:
        parse_workflow_string(raw, Path("fuzz.yml"))
    except (ValueError, yaml.YAMLError, KeyError, TypeError, AttributeError):
        pass


@settings(max_examples=100)
@given(
    st.dictionaries(
        keys=st.text(min_size=1, max_size=20),
        values=st.text(max_size=50),
        max_size=10,
    )
)
def test_action_ref_parse_never_crashes(d: dict[str, str]) -> None:
    """ActionRef.parse should handle any string without crashing."""
    for key in d:
        result = ActionRef.parse(key)
        assert result is None or isinstance(result, ActionRef)


@settings(max_examples=50)
@given(st.text(min_size=1, max_size=100))
def test_action_ref_parse_single_string(s: str) -> None:
    """ActionRef.parse should return ActionRef or None for any single string."""
    result = ActionRef.parse(s)
    assert result is None or isinstance(result, ActionRef)
