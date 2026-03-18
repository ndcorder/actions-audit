"""Markdown table output formatter."""

from __future__ import annotations

from actions_audit.models import Finding, Severity


def format_markdown(findings: list[Finding]) -> str:
    """Format findings as a Markdown table."""
    if not findings:
        return "No issues found."

    # Summary table
    counts = {sev: 0 for sev in Severity}
    files: set[str] = set()
    for f in findings:
        counts[f.severity] += 1
        files.add(str(f.file))

    summary_lines = [
        f"**Found {len(findings)} finding(s) in {len(files)} workflow(s)**",
        "",
        "| Severity | Count |",
        "|-|-|",
    ]
    for sev in Severity:
        c = counts[sev]
        if c:
            summary_lines.append(f"| {sev.value.upper()} | {c} |")
    summary_lines.append("")

    # Findings table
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

    return "\n".join(summary_lines + lines)
