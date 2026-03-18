"""Data models for actions-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        order = list(Severity)
        return order.index(self) < order.index(other)


class RuleID(str, Enum):
    MUTABLE_TAG = "mutable-tag"
    MISSING_PERMISSIONS = "missing-permissions"
    BROAD_PERMISSIONS = "broad-permissions"
    VULNERABLE_ACTION = "vulnerable-action"
    PR_TARGET_CHECKOUT = "pr-target-checkout"
    SCRIPT_INJECTION = "script-injection"
    WORKFLOW_RUN_ABUSE = "workflow-run-abuse"
    UNVERIFIED_CREATOR = "unverified-creator"
    UNPINNED_DOCKER = "unpinned-docker"
    DANGEROUS_DEFAULTS = "dangerous-defaults"
    EXCESSIVE_TOKEN_SCOPE = "excessive-token-scope"
    SELF_HOSTED_RUNNER_RISK = "self-hosted-runner-risk"
    CACHE_POISONING = "cache-poisoning"
    ARTIFACT_POISONING = "artifact-poisoning"
    CONTINUE_ON_ERROR_SECURITY = "continue-on-error-security"


@dataclass
class ActionRef:
    """A reference to a GitHub Action (e.g. actions/checkout@v4)."""

    owner: str
    repo: str
    ref: str
    raw: str

    @classmethod
    def parse(cls, uses: str) -> ActionRef | None:
        """Parse a 'uses' string like 'actions/checkout@v4'."""
        if uses.startswith("./") or uses.startswith("docker://"):
            return None
        if "@" not in uses:
            return None
        path_part, ref = uses.rsplit("@", 1)
        parts = path_part.split("/")
        if len(parts) < 2:
            return None
        return cls(owner=parts[0], repo=parts[1], ref=ref, raw=uses)

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"

    def is_pinned(self) -> bool:
        """Check if the ref is a full SHA (40 hex chars)."""
        return len(self.ref) == 40 and all(c in "0123456789abcdef" for c in self.ref.lower())


@dataclass
class Finding:
    """A security finding from a scan."""

    rule_id: RuleID
    severity: Severity
    message: str
    file: Path
    line: int = 0
    action_ref: ActionRef | None = None
    fix_suggestion: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Step:
    """A step within a job."""

    name: str | None
    uses: str | None
    run: str | None
    with_: dict[str, Any]
    env: dict[str, str]
    line: int
    raw: dict[str, Any]
    comment: str | None = None


@dataclass
class Job:
    """A job within a workflow."""

    id: str
    name: str | None
    permissions: dict[str, str] | str | None
    steps: list[Step]
    env: dict[str, str]
    line: int
    raw: dict[str, Any]


@dataclass
class Workflow:
    """A parsed GitHub Actions workflow."""

    name: str | None
    path: Path
    on: dict[str, Any] | list[str] | str
    permissions: dict[str, str] | str | None
    jobs: list[Job]
    env: dict[str, str]
    raw: dict[str, Any]

    @property
    def trigger_events(self) -> set[str]:
        if isinstance(self.on, str):
            return {self.on}
        if isinstance(self.on, list):
            return set(self.on)
        if isinstance(self.on, dict):
            return {k for k in self.on.keys() if k != "__line__"}
        return set()
