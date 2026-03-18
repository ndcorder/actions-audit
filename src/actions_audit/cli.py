"""CLI interface for actions-audit."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console

from actions_audit.config import (
    STARTER_CONFIG,
    Config,
    RuleConfig,
    load_config,
    merge_cli_overrides,
)
from actions_audit.formatters import format_findings
from actions_audit.github_api import GitHubClient
from actions_audit.models import Finding, RuleID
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

_VALID_RULE_IDS = {r.value for r in RuleID}


def _version_callback(value: bool) -> None:
    if value:
        from importlib.metadata import version

        typer.echo(f"actions-audit {version('actions-audit')}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """Scan your GitHub Actions workflows for security risks."""


def _apply_rule_filters(
    config: Config,
    *,
    ignore_rules: list[str] | None,
    only_rules: list[str] | None,
) -> None:
    """Apply --ignore-rule / --rule CLI flags to config. Mutates config in place."""
    if ignore_rules and only_rules:
        console.print("[red]Error: --ignore-rule and --rule are mutually exclusive.[/red]")
        raise typer.Exit(2)

    targets = ignore_rules or only_rules or []
    for rid in targets:
        if rid not in _VALID_RULE_IDS:
            console.print(f"[yellow]Warning: unknown rule ID '{rid}'[/yellow]")

    if ignore_rules:
        for rid in ignore_rules:
            config.rules[rid] = RuleConfig(enabled=False)
    elif only_rules:
        # Disable all, then enable only specified
        for rid in _VALID_RULE_IDS:
            config.rules[rid] = RuleConfig(enabled=False)
        for rid in only_rules:
            config.rules[rid] = RuleConfig(enabled=True)


def _load_baseline(baseline_path: Path) -> set[tuple[str, str, str]]:
    """Load baseline findings from a JSON file. Returns set of (rule_id, file, action) keys."""
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    keys: set[tuple[str, str, str]] = set()
    for f in data.get("findings", []):
        action = f.get("action", "")
        keys.add((f["rule_id"], f["file"], action))
    return keys


def _finding_key(f: Finding) -> tuple[str, str, str]:
    action = f.action_ref.raw if f.action_ref else ""
    return (f.rule_id.value, str(f.file), action)


@app.command()
def scan(
    scan_target: Path = typer.Argument(
        Path("."),
        help="File or directory to scan.",
        exists=True,
    ),
    fix: bool = typer.Option(False, "--fix", help="Auto-fix security findings where possible."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Show fixes without applying them."),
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
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress output (exit code only)."),
    ignore_rules: list[str] | None = typer.Option(
        None, "--ignore-rule", help="Rule IDs to exclude."
    ),
    only_rules: list[str] | None = typer.Option(None, "--rule", help="Only run these rule IDs."),
    baseline: Path | None = typer.Option(
        None, "--baseline", help="JSON baseline file — only show new findings."
    ),
) -> None:
    """Scan GitHub Actions workflow files for security risks."""
    # Determine if single-file mode
    single_file = scan_target.is_file()
    base_dir = scan_target.parent if single_file else scan_target

    # Load config
    if config_path is None:
        config_path = base_dir / ".actions-audit.yml"
    config = load_config(config_path)

    # Apply rule filters from CLI
    _apply_rule_filters(config, ignore_rules=ignore_rules, only_rules=only_rules)

    # Set up client
    client: GitHubClient | None = None
    if not no_network:
        client = GitHubClient()
    elif fix:
        console.print("[yellow]Warning: --fix without network skips SHA pinning.[/yellow]")

    # Merge CLI overrides
    merge_cli_overrides(config, severity=severity, client=client)

    # Discover or use single file
    if single_file:
        paths = [scan_target]
    else:
        paths = discover_workflows(scan_target, config=config)
        if not paths:
            if not quiet:
                console.print("[yellow]No workflow files found.[/yellow]")
            raise typer.Exit(0)

    all_findings: list[Finding] = []
    fix_count = 0
    for path in paths:
        try:
            workflow = parse_workflow(path)
        except Exception as e:
            if not quiet:
                console.print(f"[red]Error parsing {path}: {e}[/red]")
            continue

        findings = scan_workflow(workflow, config=config)
        all_findings.extend(findings)

        if fix and findings:
            from actions_audit.fixer import apply_all_fixes

            result = apply_all_fixes(path, findings, client)
            if result.has_changes:
                if dry_run:
                    if not quiet:
                        console.print(result.as_diff(), highlight=False)
                else:
                    path.write_text(result.fixed, encoding="utf-8")
                    if not quiet:
                        console.print(f"[green]Fixed: {path}[/green]")
                fix_count += 1

    if fix and dry_run and fix_count and not quiet:
        console.print(f"[cyan]Would fix {fix_count} file(s) (dry run)[/cyan]")

    if client:
        client.close()

    # Apply baseline filtering
    if baseline:
        baseline_keys = _load_baseline(baseline)
        all_findings = [f for f in all_findings if _finding_key(f) not in baseline_keys]

    if not quiet:
        output = format_findings(all_findings, fmt=format)
        typer.echo(output)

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
