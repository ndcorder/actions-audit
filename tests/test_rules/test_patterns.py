"""Tests for risky pattern detection rules."""

from actions_audit.models import RuleID
from actions_audit.rules.patterns import check


def test_pr_target_checkout_flagged(parse_yaml):
    wf = parse_yaml("""
name: PR Check
on: pull_request_target
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.PR_TARGET_CHECKOUT for f in findings)


def test_pr_target_no_checkout_ok(parse_yaml):
    wf = parse_yaml("""
name: PR Check
on: pull_request_target
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo "safe"
""")
    findings = check(wf)
    assert not any(f.rule_id == RuleID.PR_TARGET_CHECKOUT for f in findings)


def test_pr_target_default_ref_ok(parse_yaml):
    wf = parse_yaml("""
name: PR Check
on: pull_request_target
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
""")
    findings = check(wf)
    assert not any(f.rule_id == RuleID.PR_TARGET_CHECKOUT for f in findings)


def test_script_injection_issue_title(parse_yaml):
    wf = parse_yaml("""
name: Issue Handler
on: issues
jobs:
  process:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.SCRIPT_INJECTION for f in findings)


def test_script_injection_pr_body(parse_yaml):
    wf = parse_yaml("""
name: PR Handler
on: pull_request
jobs:
  process:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.body }}"
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.SCRIPT_INJECTION for f in findings)


def test_script_injection_comment(parse_yaml):
    wf = parse_yaml("""
name: Comment Handler
on: issue_comment
jobs:
  process:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.comment.body }}"
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.SCRIPT_INJECTION for f in findings)


def test_safe_context_no_finding(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.sha }}"
""")
    findings = check(wf)
    assert not any(f.rule_id == RuleID.SCRIPT_INJECTION for f in findings)


def test_workflow_run_artifact_flagged(parse_yaml):
    wf = parse_yaml("""
name: Deploy
on:
  workflow_run:
    workflows: ["Build"]
    types: [completed]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.WORKFLOW_RUN_ABUSE for f in findings)


def test_normal_push_no_workflow_run_finding(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
""")
    findings = check(wf)
    assert not any(f.rule_id == RuleID.WORKFLOW_RUN_ABUSE for f in findings)


def test_continue_on_error_security_action(parse_yaml):
    wf = parse_yaml("""
name: Security
on: push
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: github/codeql-action/analyze@v3
        continue-on-error: true
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.CONTINUE_ON_ERROR_SECURITY for f in findings)


def test_continue_on_error_non_security_ok(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        continue-on-error: true
""")
    findings = check(wf)
    assert not any(f.rule_id == RuleID.CONTINUE_ON_ERROR_SECURITY for f in findings)


def test_security_action_without_continue_on_error_ok(parse_yaml):
    wf = parse_yaml("""
name: Security
on: push
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: github/codeql-action/analyze@v3
""")
    findings = check(wf)
    assert not any(f.rule_id == RuleID.CONTINUE_ON_ERROR_SECURITY for f in findings)


def test_continue_on_error_trivy(parse_yaml):
    wf = parse_yaml("""
name: Security
on: push
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: aquasecurity/trivy-action@v0.20
        continue-on-error: true
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.CONTINUE_ON_ERROR_SECURITY for f in findings)
