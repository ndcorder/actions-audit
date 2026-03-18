"""Tests for the scanner module."""

from actions_audit.config import Config
from actions_audit.models import Severity
from actions_audit.parser import parse_workflow_string
from actions_audit.scanner import discover_workflows, scan_directory, scan_workflow

SAMPLE_WORKFLOW = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo hello
"""


def test_discover_workflows(tmp_path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(SAMPLE_WORKFLOW)
    (wf_dir / "deploy.yaml").write_text(SAMPLE_WORKFLOW)
    (wf_dir / "notes.txt").write_text("not a workflow")

    paths = discover_workflows(tmp_path)
    assert len(paths) == 2
    assert all(p.suffix in (".yml", ".yaml") for p in paths)


def test_discover_no_workflows(tmp_path):
    assert discover_workflows(tmp_path) == []


def test_scan_workflow_finds_issues():
    wf = parse_workflow_string(SAMPLE_WORKFLOW)
    findings = scan_workflow(wf)
    assert len(findings) > 0


def test_scan_workflow_severity_filter():
    wf = parse_workflow_string(SAMPLE_WORKFLOW)
    all_findings = scan_workflow(wf)
    high_config = Config(severity=Severity.HIGH)
    high_findings = scan_workflow(wf, config=high_config)
    assert len(high_findings) <= len(all_findings)


def test_scan_directory(tmp_path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(SAMPLE_WORKFLOW)

    findings = scan_directory(tmp_path)
    assert len(findings) > 0


def test_scan_empty_directory(tmp_path):
    findings = scan_directory(tmp_path)
    assert findings == []


def test_scan_secure_workflow():
    secure = """\
name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2
      - run: echo hello
"""
    wf = parse_workflow_string(secure)
    findings = scan_workflow(wf)
    # Should have minimal findings (only unverified creator for actions/ which is verified)
    mutable = [f for f in findings if f.rule_id.value == "mutable-tag"]
    assert len(mutable) == 0
