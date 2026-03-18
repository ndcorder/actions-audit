"""Tests for unpinned Docker image detection rule."""

from actions_audit.models import RuleID
from actions_audit.rules.docker import check


def test_unpinned_docker_latest(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://alpine:latest
""")
    findings = check(wf)
    assert len(findings) == 1
    assert findings[0].rule_id == RuleID.UNPINNED_DOCKER


def test_unpinned_docker_version_tag(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://node:18
""")
    findings = check(wf)
    assert len(findings) == 1


def test_unpinned_docker_no_tag(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://alpine
""")
    findings = check(wf)
    assert len(findings) == 1


def test_pinned_docker_sha256(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://alpine@sha256:abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890
""")
    findings = check(wf)
    assert len(findings) == 0


def test_non_docker_uses_ignored(parse_yaml):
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
    assert len(findings) == 0
