"""Output formatters for scan results."""

from __future__ import annotations

from actions_audit.formatters.github_pr import format_github_pr
from actions_audit.formatters.json_fmt import format_json
from actions_audit.formatters.markdown import format_markdown
from actions_audit.formatters.sarif import format_sarif
from actions_audit.formatters.text import format_text
from actions_audit.models import Finding

FORMATTERS = {
    "text": format_text,
    "json": format_json,
    "sarif": format_sarif,
    "markdown": format_markdown,
    "github-pr": format_github_pr,
}


def format_findings(findings: list[Finding], fmt: str = "text") -> str:
    """Format findings using the specified formatter."""
    formatter = FORMATTERS.get(fmt)
    if formatter is None:
        raise ValueError(f"Unknown format: {fmt}. Available: {', '.join(FORMATTERS)}")
    return formatter(findings)
