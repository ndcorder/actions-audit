"""Tests for artifact poisoning detection rule."""

from actions_audit.models import RuleID
from actions_audit.rules.artifacts import check


def test_download_then_execute(parse_yaml):
    wf = parse_yaml("""
name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with:
          path: dist
      - run: bash dist/deploy.sh
""")
    findings = check(wf)
    assert len(findings) == 1
    assert findings[0].rule_id == RuleID.ARTIFACT_POISONING


def test_download_then_run_relative_path(parse_yaml):
    wf = parse_yaml("""
name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
      - run: ./run.sh
""")
    findings = check(wf)
    assert len(findings) == 1


def test_download_then_chmod(parse_yaml):
    wf = parse_yaml("""
name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
      - run: chmod +x script.sh
""")
    findings = check(wf)
    assert len(findings) == 1


def test_download_no_execution_safe_echo(parse_yaml):
    wf = parse_yaml("""
name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with:
          path: dist
      - run: echo "done"
""")
    findings = check(wf)
    assert len(findings) == 0


def test_no_download_no_finding(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./build.sh
""")
    findings = check(wf)
    assert len(findings) == 0


def test_download_with_named_path_reference(parse_yaml):
    wf = parse_yaml("""
name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with:
          path: my-artifacts
      - run: cat my-artifacts/output.txt
""")
    findings = check(wf)
    assert len(findings) == 1
