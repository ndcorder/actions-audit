"""Tests for permissions audit rule."""

from actions_audit.models import RuleID
from actions_audit.rules.permissions import check


def test_missing_permissions(parse_yaml):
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
    assert any(f.rule_id == RuleID.MISSING_PERMISSIONS for f in findings)


def test_has_permissions_no_finding(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    missing = [f for f in findings if f.rule_id == RuleID.MISSING_PERMISSIONS]
    assert len(missing) == 0


def test_write_all_flagged(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    assert any(f.rule_id == RuleID.BROAD_PERMISSIONS for f in findings)


def test_broad_permissions_flagged(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
permissions:
  contents: write
  packages: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    broad = [f for f in findings if f.rule_id == RuleID.BROAD_PERMISSIONS]
    assert len(broad) == 2


def test_read_permissions_ok(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
permissions:
  contents: read
  packages: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    broad = [f for f in findings if f.rule_id == RuleID.BROAD_PERMISSIONS]
    assert len(broad) == 0


def test_job_level_permissions_satisfy_top_level(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: echo hello
""")
    findings = check(wf)
    missing = [f for f in findings if f.rule_id == RuleID.MISSING_PERMISSIONS]
    assert len(missing) == 0


def test_empty_permissions_ok(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    findings = check(wf)
    missing = [f for f in findings if f.rule_id == RuleID.MISSING_PERMISSIONS]
    assert len(missing) == 0


def test_excessive_id_token_no_oidc(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: actions/checkout@v4
""")
    findings = check(wf)
    excessive = [f for f in findings if f.rule_id == RuleID.EXCESSIVE_TOKEN_SCOPE]
    assert len(excessive) == 1
    assert "id-token" in excessive[0].message


def test_id_token_with_oidc_action_ok(parse_yaml):
    wf = parse_yaml("""
name: Deploy
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
""")
    findings = check(wf)
    excessive = [f for f in findings if f.rule_id == RuleID.EXCESSIVE_TOKEN_SCOPE]
    assert len(excessive) == 0


def test_excessive_packages_write_no_publish(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      packages: write
    steps:
      - uses: actions/checkout@v4
""")
    findings = check(wf)
    excessive = [f for f in findings if f.rule_id == RuleID.EXCESSIVE_TOKEN_SCOPE]
    assert len(excessive) == 1
    assert "packages" in excessive[0].message


def test_packages_write_with_docker_push_ok(parse_yaml):
    wf = parse_yaml("""
name: Publish
on: push
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      packages: write
    steps:
      - uses: docker/build-push-action@v5
""")
    findings = check(wf)
    excessive = [f for f in findings if f.rule_id == RuleID.EXCESSIVE_TOKEN_SCOPE]
    assert len(excessive) == 0


def test_workflow_level_permissions_fallback(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
permissions:
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
""")
    findings = check(wf)
    excessive = [f for f in findings if f.rule_id == RuleID.EXCESSIVE_TOKEN_SCOPE]
    assert len(excessive) == 1
