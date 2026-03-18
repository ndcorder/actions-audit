"""Tests for cache poisoning detection rule."""

from actions_audit.models import RuleID
from actions_audit.rules.cache import check


def test_cache_in_pr_workflow(parse_yaml):
    wf = parse_yaml("""
name: CI
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
""")
    findings = check(wf)
    assert len(findings) == 1
    assert findings[0].rule_id == RuleID.CACHE_POISONING


def test_cache_save_in_pr_workflow(parse_yaml):
    wf = parse_yaml("""
name: CI
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache/save@v4
""")
    findings = check(wf)
    assert len(findings) == 1


def test_cache_in_push_workflow_ok(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@v4
""")
    findings = check(wf)
    assert len(findings) == 0


def test_cache_restore_in_pr_ok(parse_yaml):
    wf = parse_yaml("""
name: CI
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache/restore@v4
""")
    findings = check(wf)
    assert len(findings) == 0


def test_no_cache_no_finding(parse_yaml):
    wf = parse_yaml("""
name: CI
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
""")
    findings = check(wf)
    assert len(findings) == 0
