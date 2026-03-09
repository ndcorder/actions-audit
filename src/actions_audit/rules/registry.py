"""Registry of all detection rules."""

from __future__ import annotations

from collections.abc import Callable

from actions_audit.github_api import GitHubClient
from actions_audit.models import Finding, Workflow
from actions_audit.rules import advisories, creators, mutable_tags, patterns, permissions

RuleFunc = Callable[[Workflow], list[Finding]]


def get_all_rules(client: GitHubClient | None = None) -> list[RuleFunc]:
    """Return all registered rule check functions."""
    rules: list[RuleFunc] = [
        mutable_tags.check,
        permissions.check,
        patterns.check,
        advisories.check,
    ]
    if client:
        rules.append(lambda w: creators.check(w, client=client))
    else:
        rules.append(creators.check)
    return rules
