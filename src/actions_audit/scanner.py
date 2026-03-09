"""Main scanner that orchestrates parsing, rule execution, and output."""

from __future__ import annotations

import logging
from pathlib import Path

from actions_audit.github_api import GitHubClient
from actions_audit.models import Finding, Severity, Workflow
from actions_audit.parser import parse_workflow
from actions_audit.rules.registry import get_all_rules

logger = logging.getLogger(__name__)


def discover_workflows(directory: Path) -> list[Path]:
    """Find all workflow YAML files in a directory."""
    workflows_dir = directory / ".github" / "workflows"
    if not workflows_dir.is_dir():
        return []
    return sorted(
        p for p in workflows_dir.iterdir() if p.suffix in (".yml", ".yaml") and p.is_file()
    )


def scan_workflow(
    workflow: Workflow,
    client: GitHubClient | None = None,
    min_severity: Severity | None = None,
) -> list[Finding]:
    """Run all rules against a parsed workflow and return findings."""
    rules = get_all_rules(client=client)
    findings: list[Finding] = []

    for rule in rules:
        try:
            rule_findings = rule(workflow)
            findings.extend(rule_findings)
        except Exception as e:
            logger.warning("Rule %s failed on %s: %s", rule.__name__, workflow.path, e)
            continue

    if min_severity is not None:
        severity_order = list(Severity)
        max_index = severity_order.index(min_severity)
        findings = [f for f in findings if severity_order.index(f.severity) <= max_index]

    return findings


def scan_directory(
    directory: Path,
    client: GitHubClient | None = None,
    min_severity: Severity | None = None,
) -> list[Finding]:
    """Scan all workflow files in a directory tree."""
    paths = discover_workflows(directory)
    all_findings: list[Finding] = []

    for path in paths:
        try:
            workflow = parse_workflow(path)
        except Exception as e:
            logger.warning("Failed to parse %s: %s", path, e)
            continue
        findings = scan_workflow(workflow, client=client, min_severity=min_severity)
        all_findings.extend(findings)

    return all_findings
