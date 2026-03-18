"""GitHub PR comment formatter."""

from __future__ import annotations

from actions_audit.models import Finding, Severity

MARKER = "<!-- actions-audit -->"


def format_github_pr(findings: list[Finding]) -> str:
    """Format findings as a Markdown comment suitable for posting on a PR."""
    if not findings:
        return f"{MARKER}\n## Actions Audit Results\n\nNo security findings detected."

    counts = {sev: 0 for sev in Severity}
    for f in findings:
        counts[f.severity] += 1

    parts = []
    for sev in Severity:
        c = counts[sev]
        if c:
            parts.append(f"{c} {sev.value}")
    summary = ", ".join(parts)

    lines = [
        MARKER,
        "## Actions Audit Results",
        "",
        f"**Found {len(findings)} findings** ({summary})",
        "",
        "<details>",
        "<summary>Click to expand findings</summary>",
        "",
        "| Severity | Rule | File | Line | Message |",
        "|-|-|-|-|-|",
    ]

    sorted_findings = sorted(findings, key=lambda f: f.severity)
    for f in sorted_findings:
        sev = f.severity.value.upper()
        rule = f.rule_id.value
        fname = f.file.name
        msg = f.message.replace("|", "\\|")
        lines.append(f"| {sev} | {rule} | {fname} | {f.line} | {msg} |")

    lines.append("")
    lines.append("</details>")

    return "\n".join(lines)
