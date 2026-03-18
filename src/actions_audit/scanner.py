"""Main scanner that orchestrates parsing, rule execution, and output."""

from __future__ import annotations

import logging
import re
import subprocess
from pathlib import Path

from actions_audit.config import Config
from actions_audit.models import Finding, RuleID, Severity, Workflow
from actions_audit.parser import parse_workflow
from actions_audit.rules.registry import get_all_rules

logger = logging.getLogger(__name__)

_SUPPRESS_RE = re.compile(r"actions-audit:ignore\[([^\]]+)\]")


def discover_workflows(directory: Path, config: Config | None = None) -> list[Path]:
    """Find all workflow YAML files in a directory."""
    workflows_dir = directory / ".github" / "workflows"
    if not workflows_dir.is_dir():
        return []
    paths = sorted(
        p for p in workflows_dir.iterdir() if p.suffix in (".yml", ".yaml") and p.is_file()
    )
    if config:
        paths = [p for p in paths if not config.is_path_ignored(p, base_dir=directory)]
    return paths


def _get_inline_suppressions(workflow: Workflow) -> set[tuple[int, str]]:
    suppressions: set[tuple[int, str]] = set()
    for job in workflow.jobs:
        for step in job.steps:
            if not step.comment:
                continue
            for match in _SUPPRESS_RE.finditer(step.comment):
                suppressions.add((step.line, match.group(1)))
    return suppressions


def scan_workflow(
    workflow: Workflow,
    config: Config | None = None,
) -> list[Finding]:
    """Run all rules against a parsed workflow and return findings."""
    rules = get_all_rules(config=config)
    findings: list[Finding] = []

    for rule in rules:
        try:
            rule_findings = rule(workflow)
            findings.extend(rule_findings)
        except Exception as e:
            logger.warning("Rule %s failed on %s: %s", rule.__name__, workflow.path, e)
            continue

    if config:
        # Filter disabled rules (for multi-rule functions like permissions/patterns)
        findings = [f for f in findings if config.is_rule_enabled(f.rule_id.value)]

        # Filter allowlisted actions
        findings = [
            f for f in findings if not (f.action_ref and config.is_action_allowed(f.action_ref.raw))
        ]

        # Filter allowlisted orgs (unverified-creator rule)
        findings = [
            f
            for f in findings
            if not (
                f.rule_id == RuleID.UNVERIFIED_CREATOR
                and f.action_ref
                and config.is_org_allowed(f.action_ref.owner)
            )
        ]

    # Filter inline suppressions
    suppressions = _get_inline_suppressions(workflow)
    if suppressions:
        findings = [f for f in findings if (f.line, f.rule_id.value) not in suppressions]

    # Apply severity filter
    min_severity = config.severity if config else None
    if min_severity is not None:
        severity_order = list(Severity)
        max_index = severity_order.index(min_severity)
        findings = [f for f in findings if severity_order.index(f.severity) <= max_index]

    return findings


def get_changed_workflows(directory: Path, base_ref: str) -> set[Path] | None:
    """Return workflow files changed since base_ref, or None if git unavailable."""
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", base_ref, "--", ".github/workflows/"],
            capture_output=True,
            text=True,
            cwd=directory,
        )
        if result.returncode != 0:
            return None
        return {directory / p.strip() for p in result.stdout.strip().splitlines() if p.strip()}
    except FileNotFoundError:
        return None


def scan_directory(
    directory: Path,
    config: Config | None = None,
) -> list[Finding]:
    """Scan all workflow files in a directory tree."""
    paths = discover_workflows(directory, config=config)
    all_findings: list[Finding] = []

    for path in paths:
        try:
            workflow = parse_workflow(path)
        except Exception as e:
            logger.warning("Failed to parse %s: %s", path, e)
            continue
        findings = scan_workflow(workflow, config=config)
        all_findings.extend(findings)

    return all_findings
