"""CLI interface for actions-audit."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from actions_audit.config import STARTER_CONFIG, load_config, merge_cli_overrides
from actions_audit.formatters import format_findings
from actions_audit.github_api import GitHubClient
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
    config_path: Path | None = typer.Option(
        None, "--config", help="Path to .actions-audit.yml configuration file."
    ),
) -> None:
    """Scan GitHub Actions workflow files for security risks."""
    # Load config
    if config_path is None:
        config_path = directory / ".actions-audit.yml"
    config = load_config(config_path)

    # Set up client
    client: GitHubClient | None = None
    if not no_network:
        client = GitHubClient()
    elif fix:
        console.print("[yellow]Warning: --fix requires network access. Ignoring --fix.[/yellow]")
        fix = False

    # Merge CLI overrides
    merge_cli_overrides(config, severity=severity, client=client)

    paths = discover_workflows(directory, config=config)
    if not paths:
        console.print("[yellow]No workflow files found.[/yellow]")
        raise typer.Exit(0)

    all_findings = []
    for path in paths:
        try:
            workflow = parse_workflow(path)
        except Exception as e:
            console.print(f"[red]Error parsing {path}: {e}[/red]")
            continue

        findings = scan_workflow(workflow, config=config)
        all_findings.extend(findings)

        if fix and findings:
            from actions_audit.fixer import apply_fixes

            if config.client and apply_fixes(path, findings, config.client):
                console.print(f"[green]Fixed: {path}[/green]")

    if client:
        client.close()

    output = format_findings(all_findings, fmt=format)
    console.print(output, highlight=False)

    if all_findings:
        raise typer.Exit(1)


@app.command()
def init(
    directory: Path = typer.Argument(
        Path("."),
        help="Directory to create configuration file in.",
        exists=True,
        dir_okay=True,
        file_okay=False,
    ),
) -> None:
    """Generate a starter .actions-audit.yml configuration file."""
    config_file = directory / ".actions-audit.yml"
    if config_file.exists():
        console.print(f"[yellow]Config file already exists: {config_file}[/yellow]")
        raise typer.Exit(1)
    config_file.write_text(STARTER_CONFIG, encoding="utf-8")
    console.print(f"[green]Created {config_file}[/green]")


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
