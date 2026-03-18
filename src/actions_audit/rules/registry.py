"""Registry of all detection rules."""

from __future__ import annotations

from collections.abc import Callable

from actions_audit.config import Config
from actions_audit.models import Finding, Workflow
from actions_audit.rules import (
    advisories,
    artifacts,
    cache,
    creators,
    defaults,
    docker,
    mutable_tags,
    patterns,
    permissions,
    runners,
)

RuleFunc = Callable[[Workflow], list[Finding]]


def get_all_rules(config: Config | None = None) -> list[RuleFunc]:
    """Return all registered rule check functions, skipping disabled rules."""
    client = config.client if config else None

    creator_func: RuleFunc = (
        (lambda w: creators.check(w, client=client)) if client else creators.check
    )

    # (function, rule_ids_it_produces)
    all_rules: list[tuple[RuleFunc, list[str]]] = [
        (mutable_tags.check, ["mutable-tag"]),
        (
            permissions.check,
            [
                "missing-permissions",
                "broad-permissions",
                "excessive-token-scope",
            ],
        ),
        (
            patterns.check,
            [
                "pr-target-checkout",
                "script-injection",
                "workflow-run-abuse",
                "continue-on-error-security",
            ],
        ),
        (advisories.check, ["vulnerable-action"]),
        (creator_func, ["unverified-creator"]),
        (docker.check, ["unpinned-docker"]),
        (defaults.check, ["dangerous-defaults"]),
        (runners.check, ["self-hosted-runner-risk"]),
        (cache.check, ["cache-poisoning"]),
        (artifacts.check, ["artifact-poisoning"]),
    ]

    if config:
        return [
            func
            for func, rule_ids in all_rules
            if any(config.is_rule_enabled(rid) for rid in rule_ids)
        ]

    return [func for func, _ in all_rules]
