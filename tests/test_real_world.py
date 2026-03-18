"""Tests using real-world workflow fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from actions_audit.models import RuleID
from actions_audit.parser import parse_workflow
from actions_audit.scanner import scan_workflow

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "real-world"

FIXTURE_FILES = [
    "matrix-large.yml",
    "complex-triggers.yml",
    "reusable-caller.yml",
    "yaml-anchors.yml",
    "dynamic-uses.yml",
    "multiline-run.yml",
    "kitchen-sink.yml",
    "minimal-valid.yml",
]


@pytest.fixture(params=FIXTURE_FILES)
def fixture_path(request) -> Path:
    return FIXTURES_DIR / request.param


def test_fixture_exists(fixture_path: Path) -> None:
    """Each fixture file should exist."""
    assert fixture_path.exists(), f"Missing fixture: {fixture_path.name}"


def test_fixture_parses(fixture_path: Path) -> None:
    """Each fixture should parse without errors."""
    wf = parse_workflow(fixture_path)
    assert wf is not None
    assert wf.path == fixture_path


def test_fixture_scans(fixture_path: Path) -> None:
    """Scanner should run on each fixture without crashing."""
    wf = parse_workflow(fixture_path)
    findings = scan_workflow(wf)
    assert isinstance(findings, list)


# --- Specific assertions for fixtures with known issues ---


def test_kitchen_sink_has_findings() -> None:
    """kitchen-sink.yml is intentionally insecure and should produce findings."""
    wf = parse_workflow(FIXTURES_DIR / "kitchen-sink.yml")
    findings = scan_workflow(wf)
    assert len(findings) >= 3, f"Expected >=3 findings, got {len(findings)}"
    rule_ids = {f.rule_id for f in findings}
    # Should catch at least mutable-tag and script-injection
    assert RuleID.MUTABLE_TAG in rule_ids
    assert RuleID.SCRIPT_INJECTION in rule_ids


def test_minimal_valid_parses_cleanly() -> None:
    """Minimal workflow should parse with exactly one job and one step."""
    wf = parse_workflow(FIXTURES_DIR / "minimal-valid.yml")
    assert len(wf.jobs) == 1
    assert len(wf.jobs[0].steps) == 1


def test_matrix_large_has_multiple_jobs() -> None:
    """Matrix-large fixture should have 5+ jobs."""
    wf = parse_workflow(FIXTURES_DIR / "matrix-large.yml")
    assert len(wf.jobs) >= 5


def test_complex_triggers_has_multiple_events() -> None:
    """Complex-triggers fixture should have multiple trigger events."""
    wf = parse_workflow(FIXTURES_DIR / "complex-triggers.yml")
    assert len(wf.trigger_events) >= 3


def test_reusable_caller_has_reusable_jobs() -> None:
    """Reusable-caller should have jobs that use reusable workflows."""
    wf = parse_workflow(FIXTURES_DIR / "reusable-caller.yml")
    # Reusable workflow jobs have 'uses' in raw and no steps
    reusable_jobs = [j for j in wf.jobs if "uses" in j.raw]
    assert len(reusable_jobs) >= 2
