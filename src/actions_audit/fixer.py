"""Fix orchestrator: applies per-rule fixers to workflow files."""

from __future__ import annotations

import difflib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from actions_audit.github_api import GitHubClient
from actions_audit.models import Finding

FixerFunc = Callable[[str, list[Finding], GitHubClient | None], tuple[str, list[str]]]


@dataclass
class FixResult:
    path: Path
    original: str
    fixed: str
    changes: list[str] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return self.original != self.fixed

    def as_diff(self) -> str:
        return "".join(
            difflib.unified_diff(
                self.original.splitlines(keepends=True),
                self.fixed.splitlines(keepends=True),
                fromfile=str(self.path),
                tofile=str(self.path) + " (fixed)",
            )
        )


def _get_fixers() -> list[FixerFunc]:
    from actions_audit.rules.mutable_tags import fix as mutable_tags_fix
    from actions_audit.rules.patterns import fix as patterns_fix
    from actions_audit.rules.permissions import fix as permissions_fix

    return [mutable_tags_fix, permissions_fix, patterns_fix]


def apply_all_fixes(
    path: Path,
    findings: list[Finding],
    client: GitHubClient | None = None,
) -> FixResult:
    original = path.read_text(encoding="utf-8")
    content = original
    all_changes: list[str] = []
    for fixer_fn in _get_fixers():
        content, changes = fixer_fn(content, findings, client)
        all_changes.extend(changes)
    return FixResult(path=path, original=original, fixed=content, changes=all_changes)
