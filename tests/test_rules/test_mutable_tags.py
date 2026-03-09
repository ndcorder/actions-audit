"""Tests for mutable tag detection rule."""

from actions_audit.models import RuleID
from actions_audit.rules.mutable_tags import check


def test_mutable_tag_detected(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
""")
    findings = check(wf)
    assert len(findings) == 1
    assert findings[0].rule_id == RuleID.MUTABLE_TAG
    assert "v4" in findings[0].message


def test_pinned_sha_no_finding(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2
""")
    findings = check(wf)
    assert len(findings) == 0


def test_local_action_ignored(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./local-action
""")
    findings = check(wf)
    assert len(findings) == 0


def test_run_step_ignored(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 0


def test_multiple_mutable_tags(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
      - uses: actions/cache@main
""")
    findings = check(wf)
    assert len(findings) == 3


def test_branch_tag_detected(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
""")
    findings = check(wf)
    assert len(findings) == 1
    assert "main" in findings[0].message
