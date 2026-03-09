"""CLI interface for actions-audit."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from actions_audit.formatters import format_findings
from actions_audit.github_api import GitHubClient
from actions_audit.models import Severity
from actions_audit.parser import parse_workflow
from actions_audit.scanner import discover_workflows, scan_workflow

app = typer.Typer(
    name="actions-audit",
    help="Scan your GitHub Actions workflows for security risks.",
    no_args_is_help=True,
)
console = Console()

advisories_app = typer.Typer(help="Manage the advisory database.")
app.add_typer(advisories_app, name="advisories")


@app.command()
def scan(
    directory: Path = typer.Argument(
        Path("."),
        help="Directory to scan for workflow files.",
        exists=True,
        dir_okay=True,
        file_okay=False,
    ),
    fix: bool = typer.Option(False, "--fix", help="Auto-pin mutable tags to SHA hashes."),
    format: str = typer.Option(
        "text", "--format", "-f", help="Output format: text, json, sarif, markdown."
    ),
    severity: str | None = typer.Option(
        None, "--severity", "-s", help="Minimum severity: critical, high, medium, low, info."
    ),
    no_network: bool = typer.Option(
        False, "--no-network", help="Skip rules that require network access."
    ),
) -> None:
    """Scan GitHub Actions workflow files for security risks."""
    paths = discover_workflows(directory)
    if not paths:
        console.print("[yellow]No workflow files found.[/yellow]")
        raise typer.Exit(0)

    min_severity = Severity(severity) if severity else None
    client: GitHubClient | None = None
    if not no_network:
        client = GitHubClient()
    elif fix:
        console.print("[yellow]Warning: --fix requires network access. Ignoring --fix.[/yellow]")
        fix = False

    all_findings = []
    for path in paths:
        try:
            workflow = parse_workflow(path)
        except Exception as e:
            console.print(f"[red]Error parsing {path}: {e}[/red]")
            continue

        findings = scan_workflow(workflow, client=client, min_severity=min_severity)
        all_findings.extend(findings)

        if fix and findings:
            from actions_audit.fixer import apply_fixes

            if client and apply_fixes(path, findings, client):
                console.print(f"[green]Fixed: {path}[/green]")

    if client:
        client.close()

    output = format_findings(all_findings, fmt=format)
    console.print(output, highlight=False)

    if all_findings:
        raise typer.Exit(1)


@advisories_app.command("update")
def advisories_update() -> None:
    """Update the advisory database from the remote source."""
    from actions_audit.advisories.db import update_advisories

    try:
        count = update_advisories()
        console.print(f"[green]Advisory database updated: {count} advisories.[/green]")
    except RuntimeError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1)


@advisories_app.command("info")
def advisories_info() -> None:
    """Show information about the advisory database."""
    from actions_audit.advisories.db import get_advisory_count

    count = get_advisory_count()
    console.print(f"Advisory database contains {count} entries.")


if __name__ == "__main__":
    app()
