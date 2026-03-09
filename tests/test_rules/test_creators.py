"""Tests for creator verification rule."""

from actions_audit.models import RuleID
from actions_audit.rules.creators import KNOWN_VERIFIED, check


def test_verified_creator_no_finding(parse_yaml):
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
    assert not any(f.rule_id == RuleID.UNVERIFIED_CREATOR for f in findings)


def test_unverified_creator_flagged(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: some-random-user/action@v1
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.UNVERIFIED_CREATOR for f in findings)


def test_known_verified_list():
    assert "actions" in KNOWN_VERIFIED
    assert "github" in KNOWN_VERIFIED
    assert "docker" in KNOWN_VERIFIED


def test_multiple_unverified_same_owner(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: random-user/action-a@v1
      - uses: random-user/action-b@v1
""")
    findings = check(wf)
    unverified = [f for f in findings if f.rule_id == RuleID.UNVERIFIED_CREATOR]
    assert len(unverified) == 2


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
    assert not any(f.rule_id == RuleID.UNVERIFIED_CREATOR for f in findings)
