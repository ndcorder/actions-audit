"""Tests for the configuration system."""

from pathlib import Path

import pytest

from actions_audit.config import (
    AllowlistConfig,
    Config,
    IgnoreConfig,
    RuleConfig,
    load_config,
    merge_cli_overrides,
)
from actions_audit.models import RuleID, Severity
from actions_audit.parser import parse_workflow_string
from actions_audit.scanner import scan_workflow

# --- Default config ---


def test_default_config_no_file():
    config = load_config(None)
    assert config.severity is None
    assert config.rules == {}
    assert config.allowlist.actions == []
    assert config.allowlist.orgs == []
    assert config.ignore.paths == []


def test_default_config_missing_file(tmp_path):
    config = load_config(tmp_path / "nonexistent.yml")
    assert config.severity is None
    assert config.rules == {}


# --- Loading valid config ---


def test_load_valid_config(tmp_path):
    p = tmp_path / ".actions-audit.yml"
    p.write_text(
        "severity: medium\nrules:\n  mutable-tag:\n    enabled: true\n"
        "  unverified-creator:\n    enabled: false\n"
    )
    config = load_config(p)
    assert config.severity == Severity.MEDIUM
    assert config.is_rule_enabled("mutable-tag") is True
    assert config.is_rule_enabled("unverified-creator") is False


def test_load_all_fields(tmp_path):
    p = tmp_path / ".actions-audit.yml"
    p.write_text("""\
severity: high
rules:
  mutable-tag:
    enabled: false
  script-injection:
    enabled: false
allowlist:
  actions:
    - "myorg/action@main"
    - "docker/build-push-action@*"
  orgs:
    - "myorg"
    - "trustedcorp"
ignore:
  paths:
    - ".github/workflows/legacy-*.yml"
""")
    config = load_config(p)
    assert config.severity == Severity.HIGH
    assert not config.is_rule_enabled("mutable-tag")
    assert not config.is_rule_enabled("script-injection")
    assert config.is_rule_enabled("broad-permissions")
    assert len(config.allowlist.actions) == 2
    assert len(config.allowlist.orgs) == 2
    assert len(config.ignore.paths) == 1


def test_load_empty_yaml(tmp_path):
    p = tmp_path / ".actions-audit.yml"
    p.write_text("")
    config = load_config(p)
    assert config.severity is None
    assert config.rules == {}


def test_load_rule_as_bool(tmp_path):
    p = tmp_path / ".actions-audit.yml"
    p.write_text("rules:\n  mutable-tag: false\n")
    config = load_config(p)
    assert not config.is_rule_enabled("mutable-tag")


# --- CLI overrides ---


def test_cli_overrides_severity(tmp_path):
    p = tmp_path / ".actions-audit.yml"
    p.write_text("severity: medium\n")
    config = load_config(p)
    assert config.severity == Severity.MEDIUM
    merge_cli_overrides(config, severity="critical")
    assert config.severity == Severity.CRITICAL


def test_cli_overrides_no_severity():
    config = Config()
    merge_cli_overrides(config, severity=None)
    assert config.severity is None


# --- Validation errors ---


def test_invalid_severity(tmp_path):
    p = tmp_path / ".actions-audit.yml"
    p.write_text("severity: extreme\n")
    with pytest.raises(ValueError, match="Invalid severity"):
        load_config(p)


def test_unknown_rule(tmp_path):
    p = tmp_path / ".actions-audit.yml"
    p.write_text("rules:\n  nonexistent-rule:\n    enabled: false\n")
    with pytest.raises(ValueError, match="Unknown rule"):
        load_config(p)


# --- Allowlist matching ---


def test_allowlist_exact_match():
    config = Config(allowlist=AllowlistConfig(actions=["myorg/action@main"]))
    assert config.is_action_allowed("myorg/action@main")
    assert not config.is_action_allowed("myorg/action@v2")
    assert not config.is_action_allowed("other/action@main")


def test_allowlist_wildcard_ref():
    config = Config(allowlist=AllowlistConfig(actions=["docker/build-push-action@*"]))
    assert config.is_action_allowed("docker/build-push-action@v5")
    assert config.is_action_allowed("docker/build-push-action@main")
    assert not config.is_action_allowed("other/action@v5")


def test_allowlist_wildcard_owner():
    config = Config(allowlist=AllowlistConfig(actions=["myorg/*@*"]))
    assert config.is_action_allowed("myorg/any-action@v1")
    assert not config.is_action_allowed("other/action@v1")


def test_allowlist_org():
    config = Config(allowlist=AllowlistConfig(orgs=["myorg"]))
    assert config.is_org_allowed("myorg")
    assert config.is_org_allowed("MyOrg")  # case insensitive
    assert not config.is_org_allowed("other")


# --- Path ignore matching ---


def test_path_ignore_matching(tmp_path):
    config = Config(ignore=IgnoreConfig(paths=[".github/workflows/legacy-*.yml"]))
    p_legacy = tmp_path / ".github" / "workflows" / "legacy-deploy.yml"
    p_ci = tmp_path / ".github" / "workflows" / "ci.yml"
    assert config.is_path_ignored(p_legacy, base_dir=tmp_path)
    assert not config.is_path_ignored(p_ci, base_dir=tmp_path)


def test_path_ignore_no_base_dir():
    config = Config(ignore=IgnoreConfig(paths=["*legacy*"]))
    assert config.is_path_ignored(Path("legacy-deploy.yml"))
    assert not config.is_path_ignored(Path("ci.yml"))


# --- Inline suppression ---


def test_inline_suppression_parsing():
    yaml_str = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: some/action@main  # actions-audit:ignore[mutable-tag]
"""
    wf = parse_workflow_string(yaml_str)
    step = wf.jobs[0].steps[0]
    assert step.comment is not None
    assert "actions-audit:ignore[mutable-tag]" in step.comment


def test_inline_suppression_filtering():
    yaml_str = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: some/action@main  # actions-audit:ignore[mutable-tag]
"""
    wf = parse_workflow_string(yaml_str)
    findings = scan_workflow(wf)
    mutable = [f for f in findings if f.rule_id == RuleID.MUTABLE_TAG]
    assert len(mutable) == 0


def test_inline_suppression_only_affects_specified_rule():
    yaml_str = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: some/action@main  # actions-audit:ignore[mutable-tag]
"""
    wf = parse_workflow_string(yaml_str)
    findings = scan_workflow(wf)
    # mutable-tag suppressed, but unverified-creator should still fire
    mutable = [f for f in findings if f.rule_id == RuleID.MUTABLE_TAG]
    unverified = [f for f in findings if f.rule_id == RuleID.UNVERIFIED_CREATOR]
    assert len(mutable) == 0
    assert len(unverified) > 0


def test_no_comment_no_suppression():
    yaml_str = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: some/action@main
"""
    wf = parse_workflow_string(yaml_str)
    step = wf.jobs[0].steps[0]
    assert step.comment is None
    findings = scan_workflow(wf)
    mutable = [f for f in findings if f.rule_id == RuleID.MUTABLE_TAG]
    assert len(mutable) > 0


# --- Config integration with scanner ---


def test_disabled_rule_suppresses_findings():
    yaml_str = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: some/action@main
"""
    wf = parse_workflow_string(yaml_str)
    config = Config(rules={"mutable-tag": RuleConfig(enabled=False)})
    findings = scan_workflow(wf, config=config)
    mutable = [f for f in findings if f.rule_id == RuleID.MUTABLE_TAG]
    assert len(mutable) == 0


def test_allowlist_suppresses_findings():
    yaml_str = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: myorg/action@main
"""
    wf = parse_workflow_string(yaml_str)
    config = Config(allowlist=AllowlistConfig(actions=["myorg/action@*"]))
    findings = scan_workflow(wf, config=config)
    # All action-specific findings for this action should be suppressed
    action_findings = [
        f for f in findings if f.action_ref and f.action_ref.raw == "myorg/action@main"
    ]
    assert len(action_findings) == 0


def test_org_allowlist_suppresses_unverified_creator():
    yaml_str = """\
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: customorg/action@v1
"""
    wf = parse_workflow_string(yaml_str)
    config = Config(allowlist=AllowlistConfig(orgs=["customorg"]))
    findings = scan_workflow(wf, config=config)
    unverified = [f for f in findings if f.rule_id == RuleID.UNVERIFIED_CREATOR]
    assert len(unverified) == 0


def test_discover_workflows_respects_path_ignore(tmp_path):
    from actions_audit.scanner import discover_workflows

    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text("name: CI\non: push\njobs: {}\n")
    (wf_dir / "legacy-deploy.yml").write_text("name: Legacy\non: push\njobs: {}\n")

    config = Config(ignore=IgnoreConfig(paths=[".github/workflows/legacy-*.yml"]))
    paths = discover_workflows(tmp_path, config=config)
    assert len(paths) == 1
    assert paths[0].name == "ci.yml"
