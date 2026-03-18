"""Tests for the fixer orchestrator and per-rule fix functions."""

from pathlib import Path
from unittest.mock import MagicMock

from actions_audit.fixer import FixResult, apply_all_fixes
from actions_audit.models import ActionRef, Finding, RuleID, Severity
from actions_audit.rules.mutable_tags import fix as mutable_tags_fix
from actions_audit.rules.patterns import fix as patterns_fix
from actions_audit.rules.permissions import fix as permissions_fix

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


# --- FixResult tests ---


def test_fix_result_has_changes():
    r = FixResult(path=Path("x.yml"), original="a", fixed="b")
    assert r.has_changes is True


def test_fix_result_no_changes():
    r = FixResult(path=Path("x.yml"), original="a", fixed="a")
    assert r.has_changes is False


def test_fix_result_as_diff():
    r = FixResult(
        path=Path("ci.yml"),
        original="line1\nline2\n",
        fixed="line1\nchanged\n",
        changes=["changed line2"],
    )
    diff = r.as_diff()
    assert "--- ci.yml" in diff
    assert "+++ ci.yml (fixed)" in diff
    assert "-line2" in diff
    assert "+changed" in diff


# --- Mutable tag fix tests ---


def test_mutable_tag_fix_pins_actions():
    content = SAMPLE_WORKFLOW
    client = _mock_client()
    findings = _mutable_findings(Path("ci.yml"))
    fixed, changes = mutable_tags_fix(content, findings, client)

    assert FAKE_SHA in fixed
    assert "# v4" in fixed
    assert "actions/checkout@v4" not in fixed
    assert len(changes) == 2
    assert "Pinned" in changes[0]


def test_mutable_tag_fix_no_findings():
    content = SAMPLE_WORKFLOW
    fixed, changes = mutable_tags_fix(content, [], _mock_client())
    assert fixed == content
    assert changes == []


def test_mutable_tag_fix_sha_resolve_fails():
    client = MagicMock()
    client.resolve_ref_to_sha.return_value = None
    findings = _mutable_findings(Path("ci.yml"))
    fixed, changes = mutable_tags_fix(SAMPLE_WORKFLOW, findings, client)
    assert fixed == SAMPLE_WORKFLOW
    assert changes == []


def test_mutable_tag_fix_no_client():
    findings = _mutable_findings(Path("ci.yml"))
    fixed, changes = mutable_tags_fix(SAMPLE_WORKFLOW, findings, None)
    assert fixed == SAMPLE_WORKFLOW
    assert changes == []


# --- Permissions fix tests ---


def test_permissions_fix_adds_block():
    workflow = """\
name: CI
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
    findings = [
        Finding(
            rule_id=RuleID.MISSING_PERMISSIONS,
            severity=Severity.MEDIUM,
            message="missing permissions",
            file=Path("ci.yml"),
            line=1,
        )
    ]
    fixed, changes = permissions_fix(workflow, findings, None)

    assert "permissions:" in fixed
    assert "contents: read" in fixed
    assert len(changes) == 1
    assert "Added default permissions" in changes[0]
    # Should be inserted between on: block and jobs:
    lines = fixed.split("\n")
    perm_idx = next(i for i, ln in enumerate(lines) if ln.startswith("permissions:"))
    jobs_idx = next(i for i, ln in enumerate(lines) if ln.startswith("jobs:"))
    assert perm_idx < jobs_idx


def test_permissions_fix_already_has_permissions():
    workflow = """\
name: CI
on: push
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
    findings = [
        Finding(
            rule_id=RuleID.MISSING_PERMISSIONS,
            severity=Severity.MEDIUM,
            message="missing permissions",
            file=Path("ci.yml"),
            line=1,
        )
    ]
    fixed, changes = permissions_fix(workflow, findings, None)

    assert fixed == workflow
    assert changes == []


def test_permissions_fix_no_findings():
    fixed, changes = permissions_fix(SAMPLE_WORKFLOW, [], None)
    assert fixed == SAMPLE_WORKFLOW
    assert changes == []


# --- Script injection fix tests ---


def test_script_injection_fix_simple():
    workflow = """\
name: CI
on: issues
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - name: Echo title
        run: echo "${{ github.event.issue.title }}"
"""
    findings = [
        Finding(
            rule_id=RuleID.SCRIPT_INJECTION,
            severity=Severity.HIGH,
            message="injection",
            file=Path("ci.yml"),
            line=8,
        )
    ]
    fixed, changes = patterns_fix(workflow, findings, None)

    # The run: line should no longer have the raw expression
    for line in fixed.split("\n"):
        if line.strip().startswith("run:"):
            assert "${{ github.event.issue.title }}" not in line
    assert "$ISSUE_TITLE" in fixed
    assert "ISSUE_TITLE:" in fixed
    # The expression should appear in the env: mapping
    assert "${{ github.event.issue.title }}" in fixed
    assert len(changes) == 1
    assert "ISSUE_TITLE" in changes[0]


def test_script_injection_fix_existing_env():
    workflow = """\
name: CI
on: issues
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - name: Echo title
        env:
          FOO: bar
        run: echo "${{ github.event.issue.title }}"
"""
    findings = [
        Finding(
            rule_id=RuleID.SCRIPT_INJECTION,
            severity=Severity.HIGH,
            message="injection",
            file=Path("ci.yml"),
            line=10,
        )
    ]
    fixed, changes = patterns_fix(workflow, findings, None)

    assert "$ISSUE_TITLE" in fixed
    assert "ISSUE_TITLE:" in fixed
    # The existing env should still be there
    assert "FOO: bar" in fixed
    assert len(changes) == 1


def test_script_injection_fix_no_findings():
    fixed, changes = patterns_fix(SAMPLE_WORKFLOW, [], None)
    assert fixed == SAMPLE_WORKFLOW
    assert changes == []


# --- Orchestrator tests ---


def test_orchestrator_applies_multiple_fixes(tmp_path):
    workflow = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Echo
        run: echo "${{ github.event.issue.title }}"
"""
    wf_file = tmp_path / "ci.yml"
    wf_file.write_text(workflow)

    findings = [
        Finding(
            rule_id=RuleID.MUTABLE_TAG,
            severity=Severity.HIGH,
            message="mutable",
            file=wf_file,
            line=7,
            action_ref=ActionRef("actions", "checkout", "v4", "actions/checkout@v4"),
        ),
        Finding(
            rule_id=RuleID.MISSING_PERMISSIONS,
            severity=Severity.MEDIUM,
            message="missing permissions",
            file=wf_file,
            line=1,
        ),
        Finding(
            rule_id=RuleID.SCRIPT_INJECTION,
            severity=Severity.HIGH,
            message="injection",
            file=wf_file,
            line=9,
        ),
    ]

    client = _mock_client()
    result = apply_all_fixes(wf_file, findings, client)

    assert result.has_changes
    assert FAKE_SHA in result.fixed
    assert "permissions:" in result.fixed
    assert "$ISSUE_TITLE" in result.fixed
    assert len(result.changes) >= 3


def test_orchestrator_no_changes(tmp_path):
    wf_file = tmp_path / "ci.yml"
    wf_file.write_text(SAMPLE_WORKFLOW)

    result = apply_all_fixes(wf_file, [], None)
    assert not result.has_changes
    assert result.changes == []


# --- Dry-run test ---


def test_dry_run_does_not_modify_file(tmp_path):
    workflow = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""
    wf_file = tmp_path / "ci.yml"
    wf_file.write_text(workflow)
    original_content = wf_file.read_text()

    findings = [
        Finding(
            rule_id=RuleID.MISSING_PERMISSIONS,
            severity=Severity.MEDIUM,
            message="missing permissions",
            file=wf_file,
            line=1,
        ),
    ]

    result = apply_all_fixes(wf_file, findings, None)
    assert result.has_changes

    # Simulate dry-run: don't write the file
    # (in the CLI, dry_run=True skips the write)
    assert wf_file.read_text() == original_content

    # Diff should be non-empty
    assert result.as_diff() != ""
