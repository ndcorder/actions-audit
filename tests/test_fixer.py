"""Tests for the auto-pinning fixer."""

from pathlib import Path
from unittest.mock import MagicMock

from actions_audit.fixer import apply_fixes, fix_workflow
from actions_audit.models import ActionRef, Finding, RuleID, Severity

SAMPLE_WORKFLOW = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
"""

FAKE_SHA = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"


def _mock_client():
    client = MagicMock()
    client.resolve_ref_to_sha.return_value = FAKE_SHA
    return client


def _mutable_findings(path: Path) -> list[Finding]:
    return [
        Finding(
            rule_id=RuleID.MUTABLE_TAG,
            severity=Severity.HIGH,
            message="mutable",
            file=path,
            line=7,
            action_ref=ActionRef("actions", "checkout", "v4", "actions/checkout@v4"),
        ),
        Finding(
            rule_id=RuleID.MUTABLE_TAG,
            severity=Severity.HIGH,
            message="mutable",
            file=path,
            line=8,
            action_ref=ActionRef("actions", "setup-node", "v4", "actions/setup-node@v4"),
        ),
    ]


def test_fix_workflow_pins_actions(tmp_path):
    wf_file = tmp_path / "ci.yml"
    wf_file.write_text(SAMPLE_WORKFLOW)

    client = _mock_client()
    findings = _mutable_findings(wf_file)
    result = fix_workflow(wf_file, findings, client)

    assert result is not None
    assert FAKE_SHA in result
    assert "# v4" in result
    assert "actions/checkout@v4" not in result


def test_fix_workflow_no_mutable_tags(tmp_path):
    wf_file = tmp_path / "ci.yml"
    wf_file.write_text(SAMPLE_WORKFLOW)

    client = _mock_client()
    result = fix_workflow(wf_file, [], client)
    assert result is None


def test_fix_workflow_sha_resolve_fails(tmp_path):
    wf_file = tmp_path / "ci.yml"
    wf_file.write_text(SAMPLE_WORKFLOW)

    client = MagicMock()
    client.resolve_ref_to_sha.return_value = None
    findings = _mutable_findings(wf_file)
    result = fix_workflow(wf_file, findings, client)
    assert result is None


def test_apply_fixes_writes_file(tmp_path):
    wf_file = tmp_path / "ci.yml"
    wf_file.write_text(SAMPLE_WORKFLOW)

    client = _mock_client()
    findings = _mutable_findings(wf_file)
    changed = apply_fixes(wf_file, findings, client)

    assert changed is True
    content = wf_file.read_text()
    assert FAKE_SHA in content


def test_apply_fixes_no_changes(tmp_path):
    wf_file = tmp_path / "ci.yml"
    wf_file.write_text(SAMPLE_WORKFLOW)

    client = _mock_client()
    changed = apply_fixes(wf_file, [], client)
    assert changed is False
