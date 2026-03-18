"""Plain text output formatter using Rich."""

from __future__ import annotations

from io import StringIO

from rich.console import Console
from rich.table import Table

from actions_audit.models import Finding, Severity

SEVERITY_COLORS = {
    Severity.CRITICAL: "red bold",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}


def format_text(findings: list[Finding]) -> str:
    """Format findings as rich text output."""
    if not findings:
        return "No issues found."

    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=120)

    table = Table(title="Actions Audit Findings", show_lines=True)
    table.add_column("Severity", style="bold", width=10)
    table.add_column("Rule", width=22)
    table.add_column("File:Line", width=30)
    table.add_column("Message")

    sorted_findings = sorted(findings, key=lambda f: f.severity)
    for f in sorted_findings:
        style = SEVERITY_COLORS.get(f.severity, "")
        table.add_row(
            f"[{style}]{f.severity.value.upper()}[/]",
            f.rule_id.value,
            f"{f.file}:{f.line}",
            f.message,
        )

    console.print(table)

    summary = _summarize(findings)
    console.print(f"\n{summary}")

    return buf.getvalue()


def _summarize(findings: list[Finding]) -> str:
    counts: dict[str, int] = {}
    files: set[str] = set()
    for f in findings:
        key = f.severity.value
        counts[key] = counts.get(key, 0) + 1
        files.add(str(f.file))

    parts = []
    for sev in Severity:
        count = counts.get(sev.value, 0)
        if count:
            color = SEVERITY_COLORS.get(sev, "")
            parts.append(f"[{color}]{count} {sev.value}[/]")
    total = len(findings)
    file_count = len(files)
    return f"Found {total} finding(s) in {file_count} workflow(s): {' · '.join(parts)}"
