"""Tests for advisory database rule."""

from actions_audit.models import RuleID
from actions_audit.rules.advisories import _version_matches, check


def test_vulnerable_action_detected(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: tj-actions/changed-files@v39
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.VULNERABLE_ACTION for f in findings)


def test_safe_version_no_finding(parse_yaml):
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
    # v4 is not in affected versions for checkout advisory (<=3.6.0)
    vuln = [f for f in findings if f.rule_id == RuleID.VULNERABLE_ACTION]
    assert len(vuln) == 0


def test_checkout_old_version_flagged(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.VULNERABLE_ACTION for f in findings)


def test_version_matches_lte():
    assert _version_matches("3.5.0", ["<=3.6.0"])
    assert _version_matches("3.6.0", ["<=3.6.0"])
    assert not _version_matches("3.7.0", ["<=3.6.0"])


def test_version_matches_lte_multidigit():
    """Regression: lexicographic comparison treated 3.10 < 3.6 as True."""
    assert not _version_matches("3.10.0", ["<=3.6.0"])
    assert _version_matches("3.10.0", ["<=3.10.0"])
    assert _version_matches("3.10.0", ["<=3.11.0"])


def test_version_matches_exact():
    assert _version_matches("v39", ["v39"])
    assert not _version_matches("v46", ["v39"])


def test_version_matches_with_v_prefix():
    assert _version_matches("v1", ["v1"])
    assert _version_matches("1", ["v1"])
