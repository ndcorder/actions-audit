"""Markdown table output formatter."""

from __future__ import annotations

from actions_audit.models import Finding


def format_markdown(findings: list[Finding]) -> str:
    """Format findings as a Markdown table."""
    if not findings:
        return "No issues found."

    lines = [
        "| Severity | Rule | File:Line | Message |",
        "|-|-|-|-|",
    ]

    sorted_findings = sorted(findings, key=lambda f: f.severity)
    for f in sorted_findings:
        sev = f.severity.value.upper()
        rule = f.rule_id.value
        loc = f"{f.file}:{f.line}"
        msg = f.message.replace("|", "\\|")
        lines.append(f"| {sev} | {rule} | {loc} | {msg} |")

    lines.append("")
    lines.append(f"**Total: {len(findings)} issue(s)**")
    return "\n".join(lines)
