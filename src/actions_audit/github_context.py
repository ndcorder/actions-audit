"""Auto-detect GitHub Actions environment for CI integration."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass


@dataclass
class GitHubContext:
    """Auto-detected from GitHub Actions environment variables."""

    token: str
    repository: str
    event_name: str
    pr_number: int | None
    sha: str
    ref: str
    server_url: str
    api_url: str

    @classmethod
    def from_env(cls) -> GitHubContext | None:
        """Detect GitHub Actions environment. Returns None if not in Actions."""
        if os.environ.get("GITHUB_ACTIONS") != "true":
            return None

        token = os.environ.get("GITHUB_TOKEN", "")
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        event_name = os.environ.get("GITHUB_EVENT_NAME", "")
        sha = os.environ.get("GITHUB_SHA", "")
        ref = os.environ.get("GITHUB_REF", "")
        server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")

        pr_number = _parse_pr_number(os.environ.get("GITHUB_EVENT_PATH"))

        return cls(
            token=token,
            repository=repository,
            event_name=event_name,
            pr_number=pr_number,
            sha=sha,
            ref=ref,
            server_url=server_url,
            api_url=api_url,
        )


def _parse_pr_number(event_path: str | None) -> int | None:
    """Extract pull request number from the event payload JSON."""
    if not event_path:
        return None
    try:
        with open(event_path, encoding="utf-8") as f:
            data = json.load(f)
        pr = data.get("pull_request", {})
        number = pr.get("number")
        return int(number) if number is not None else None
    except (OSError, json.JSONDecodeError, ValueError, TypeError):
        return None
