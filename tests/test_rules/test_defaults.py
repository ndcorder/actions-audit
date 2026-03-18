"""Tests for dangerous environment variable defaults rule."""

from actions_audit.models import RuleID
from actions_audit.rules.defaults import check


def test_workflow_level_unsecure_commands(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: "true"
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 1
    assert findings[0].rule_id == RuleID.DANGEROUS_DEFAULTS
    assert "ACTIONS_ALLOW_UNSECURE_COMMANDS" in findings[0].message


def test_job_level_runner_debug(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      ACTIONS_RUNNER_DEBUG: "true"
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 1
    assert "ACTIONS_RUNNER_DEBUG" in findings[0].message


def test_step_level_dangerous_var(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
        env:
          ACTIONS_ALLOW_UNSECURE_COMMANDS: "true"
""")
    findings = check(wf)
    assert len(findings) == 1


def test_false_value_no_finding(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: "false"
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 0


def test_clean_workflow_no_finding(parse_yaml):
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


def test_boolean_true_detected(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
env:
  ACTIONS_RUNNER_DEBUG: true
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 1
