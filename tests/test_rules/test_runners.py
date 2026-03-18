"""Tests for self-hosted runner risk detection rule."""

from actions_audit.models import RuleID
from actions_audit.rules.runners import check


def test_self_hosted_on_external_trigger(parse_yaml):
    wf = parse_yaml("""
name: PR Handler
on: pull_request_target
jobs:
  build:
    runs-on: self-hosted
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 1
    assert findings[0].rule_id == RuleID.SELF_HOSTED_RUNNER_RISK


def test_custom_runner_on_issue_comment(parse_yaml):
    wf = parse_yaml("""
name: Issue Handler
on: issue_comment
jobs:
  build:
    runs-on: my-custom-runner
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 1


def test_self_hosted_list_on_external_trigger(parse_yaml):
    wf = parse_yaml("""
name: PR Handler
on: issues
jobs:
  build:
    runs-on: [self-hosted, linux]
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 1


def test_github_hosted_on_external_trigger_ok(parse_yaml):
    wf = parse_yaml("""
name: PR Handler
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 0


def test_self_hosted_on_push_ok(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: self-hosted
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 0


def test_discussion_trigger(parse_yaml):
    wf = parse_yaml("""
name: Discussion Handler
on: discussion
jobs:
  build:
    runs-on: self-hosted
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert len(findings) == 1
