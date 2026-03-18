"""Configuration system for actions-audit."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from actions_audit.github_api import GitHubClient
from actions_audit.models import RuleID, Severity


@dataclass
class RuleConfig:
    enabled: bool = True


@dataclass
class AllowlistConfig:
    actions: list[str] = field(default_factory=list)
    orgs: list[str] = field(default_factory=list)


@dataclass
class IgnoreConfig:
    paths: list[str] = field(default_factory=list)


@dataclass
class Config:
    severity: Severity | None = None
    rules: dict[str, RuleConfig] = field(default_factory=dict)
    allowlist: AllowlistConfig = field(default_factory=AllowlistConfig)
    ignore: IgnoreConfig = field(default_factory=IgnoreConfig)
    client: GitHubClient | None = field(default=None, repr=False)

    def is_rule_enabled(self, rule_id: str) -> bool:
        if rule_id in self.rules:
            return self.rules[rule_id].enabled
        return True

    def is_action_allowed(self, action_raw: str) -> bool:
        return any(
            _matches_action_pattern(action_raw, pattern) for pattern in self.allowlist.actions
        )

    def is_org_allowed(self, org: str) -> bool:
        return org.lower() in {o.lower() for o in self.allowlist.orgs}

    def is_path_ignored(self, path: Path, base_dir: Path | None = None) -> bool:
        rel = str(path)
        if base_dir:
            try:
                rel = str(path.relative_to(base_dir))
            except ValueError:
                pass
        return any(fnmatch.fnmatch(rel, pattern) for pattern in self.ignore.paths)


def _matches_action_pattern(action_raw: str, pattern: str) -> bool:
    if "@" in pattern and "@" in action_raw:
        pat_path, pat_ref = pattern.rsplit("@", 1)
        act_path, act_ref = action_raw.rsplit("@", 1)
        if pat_ref == "*":
            return fnmatch.fnmatch(act_path, pat_path)
        return fnmatch.fnmatch(act_path, pat_path) and fnmatch.fnmatch(act_ref, pat_ref)
    return fnmatch.fnmatch(action_raw, pattern)


_VALID_RULE_IDS = {r.value for r in RuleID}
_VALID_SEVERITIES = {s.value for s in Severity}


def load_config(path: Path | None = None) -> Config:
    """Load configuration from a YAML file. Returns defaults if path is None or missing."""
    if path is None or not path.exists():
        return Config()

    text = path.read_text(encoding="utf-8")
    raw = yaml.safe_load(text)
    if not isinstance(raw, dict):
        return Config()

    return _parse_config(raw)


def _parse_config(raw: dict[str, Any]) -> Config:
    config = Config()

    if "severity" in raw:
        sev = raw["severity"]
        if isinstance(sev, str):
            sev_lower = sev.lower()
            if sev_lower not in _VALID_SEVERITIES:
                raise ValueError(
                    f"Invalid severity '{sev}'. "
                    f"Must be one of: {', '.join(sorted(_VALID_SEVERITIES))}"
                )
            config.severity = Severity(sev_lower)

    if "rules" in raw:
        rules_raw = raw["rules"]
        if isinstance(rules_raw, dict):
            for rule_id, rule_data in rules_raw.items():
                if rule_id not in _VALID_RULE_IDS:
                    raise ValueError(
                        f"Unknown rule '{rule_id}'. "
                        f"Valid rules: {', '.join(sorted(_VALID_RULE_IDS))}"
                    )
                if isinstance(rule_data, dict):
                    config.rules[rule_id] = RuleConfig(enabled=rule_data.get("enabled", True))
                elif isinstance(rule_data, bool):
                    config.rules[rule_id] = RuleConfig(enabled=rule_data)

    if "allowlist" in raw:
        al = raw["allowlist"]
        if isinstance(al, dict):
            config.allowlist = AllowlistConfig(
                actions=al.get("actions") or [],
                orgs=al.get("orgs") or [],
            )

    if "ignore" in raw:
        ig = raw["ignore"]
        if isinstance(ig, dict):
            config.ignore = IgnoreConfig(paths=ig.get("paths") or [])

    return config


def merge_cli_overrides(
    config: Config,
    *,
    severity: str | None = None,
    client: GitHubClient | None = None,
) -> Config:
    """Merge CLI flag values into an existing Config. Mutates and returns config."""
    if severity:
        config.severity = Severity(severity.lower())
    config.client = client
    return config


STARTER_CONFIG = """\
# actions-audit configuration
# See https://github.com/ndcorder/actions-audit for documentation.

# Minimum severity level to report (critical, high, medium, low, info).
# Findings below this level are suppressed.
# severity: medium

# Per-rule configuration. Set enabled: false to disable a rule.
# rules:
#   mutable-tag:
#     enabled: true
#   missing-permissions:
#     enabled: true
#   broad-permissions:
#     enabled: true
#   vulnerable-action:
#     enabled: true
#   pr-target-checkout:
#     enabled: true
#   script-injection:
#     enabled: true
#   workflow-run-abuse:
#     enabled: true
#   unverified-creator:
#     enabled: true

# Allowlist trusted actions and organizations.
# allowlist:
#   actions:
#     - "myorg/internal-action@main"
#     - "docker/build-push-action@*"
#   orgs:
#     - "myorg"

# Ignore specific workflow files by glob pattern.
# ignore:
#   paths:
#     - ".github/workflows/legacy-*.yml"

# Inline suppression: add comments to workflow lines to suppress findings.
# Example: uses: some/action@main  # actions-audit:ignore[mutable-tag]
"""
