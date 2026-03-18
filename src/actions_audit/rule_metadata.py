"""Rule metadata for enhanced SARIF output and documentation."""

from __future__ import annotations

from actions_audit.models import RuleID, Severity

_BASE_URL = "https://github.com/ndcorder/actions-audit"

RULE_METADATA: dict[str, dict] = {
    RuleID.MUTABLE_TAG.value: {
        "short": "Action referenced by mutable tag instead of pinned SHA",
        "full": (
            "Actions referenced by version tags (v1, v2) or branch names can be changed by the "
            "action author at any time. Pin actions to a full commit SHA to prevent supply-chain "
            "attacks."
        ),
        "tags": ["security", "supply-chain"],
        "default_severity": Severity.HIGH,
    },
    RuleID.MISSING_PERMISSIONS.value: {
        "short": "Workflow does not declare explicit permissions",
        "full": (
            "Without explicit permissions, workflows receive the default token permissions which "
            "may be overly broad. Declare permissions at the workflow or job level."
        ),
        "tags": ["security", "permissions"],
        "default_severity": Severity.MEDIUM,
    },
    RuleID.BROAD_PERMISSIONS.value: {
        "short": "Workflow or job uses overly broad permissions",
        "full": (
            "Using 'write-all' or 'permissions: write-all' grants unnecessary access. "
            "Apply the principle of least privilege."
        ),
        "tags": ["security", "permissions"],
        "default_severity": Severity.HIGH,
    },
    RuleID.VULNERABLE_ACTION.value: {
        "short": "Action has known security vulnerabilities",
        "full": (
            "The referenced action version has known security advisories. "
            "Update to a patched version."
        ),
        "tags": ["security", "vulnerability"],
        "default_severity": Severity.CRITICAL,
    },
    RuleID.PR_TARGET_CHECKOUT.value: {
        "short": "pull_request_target workflow checks out PR head",
        "full": (
            "Workflows triggered by pull_request_target that check out the PR head ref run "
            "untrusted code with write permissions. This is a critical code injection vector."
        ),
        "tags": ["security", "code-injection"],
        "default_severity": Severity.CRITICAL,
    },
    RuleID.SCRIPT_INJECTION.value: {
        "short": "User-controlled input used unsafely in run script",
        "full": (
            "GitHub context expressions like github.event.pull_request.title can contain "
            "attacker-controlled content. Using them directly in run: blocks enables script "
            "injection."
        ),
        "tags": ["security", "code-injection"],
        "default_severity": Severity.HIGH,
    },
    RuleID.WORKFLOW_RUN_ABUSE.value: {
        "short": "workflow_run trigger may expose privileged context",
        "full": (
            "Workflows triggered by workflow_run inherit the privileges of the triggering "
            "workflow. Ensure artifacts and outputs from the triggering workflow are validated."
        ),
        "tags": ["security", "code-injection"],
        "default_severity": Severity.MEDIUM,
    },
    RuleID.UNVERIFIED_CREATOR.value: {
        "short": "Action created by unverified organization",
        "full": (
            "The action is published by an organization that is not verified on GitHub. "
            "Prefer actions from verified creators."
        ),
        "tags": ["security", "supply-chain"],
        "default_severity": Severity.LOW,
    },
    RuleID.UNPINNED_DOCKER.value: {
        "short": "Docker image used without pinned digest",
        "full": (
            "Docker images referenced by tag (e.g. :latest) can change without notice. "
            "Pin to a specific digest (sha256:...) for reproducibility."
        ),
        "tags": ["security", "supply-chain"],
        "default_severity": Severity.MEDIUM,
    },
    RuleID.DANGEROUS_DEFAULTS.value: {
        "short": "Workflow uses dangerous default settings",
        "full": (
            "Some workflow configurations use insecure defaults that should be explicitly "
            "overridden for safety."
        ),
        "tags": ["security", "configuration"],
        "default_severity": Severity.MEDIUM,
    },
    RuleID.EXCESSIVE_TOKEN_SCOPE.value: {
        "short": "Job or step requests more token permissions than needed",
        "full": (
            "Granting excessive GITHUB_TOKEN scopes increases the blast radius if a step is "
            "compromised. Apply the principle of least privilege."
        ),
        "tags": ["security", "permissions"],
        "default_severity": Severity.MEDIUM,
    },
    RuleID.SELF_HOSTED_RUNNER_RISK.value: {
        "short": "Workflow runs on self-hosted runner with public repo risks",
        "full": (
            "Self-hosted runners on public repos can be targeted by malicious PRs. "
            "Restrict runner labels and use ephemeral runners."
        ),
        "tags": ["security", "infrastructure"],
        "default_severity": Severity.HIGH,
    },
    RuleID.CACHE_POISONING.value: {
        "short": "Workflow cache may be vulnerable to poisoning",
        "full": (
            "Caches shared across branches can be poisoned by a malicious PR to inject "
            "arbitrary content into trusted builds."
        ),
        "tags": ["security", "supply-chain"],
        "default_severity": Severity.MEDIUM,
    },
    RuleID.ARTIFACT_POISONING.value: {
        "short": "Workflow artifact handling may be vulnerable to poisoning",
        "full": (
            "Downloading and using artifacts from untrusted workflows without validation "
            "can lead to code execution via artifact poisoning."
        ),
        "tags": ["security", "supply-chain"],
        "default_severity": Severity.MEDIUM,
    },
    RuleID.CONTINUE_ON_ERROR_SECURITY.value: {
        "short": "continue-on-error may mask security-relevant failures",
        "full": (
            "Using continue-on-error on security-sensitive steps can hide failures "
            "that should block the workflow."
        ),
        "tags": ["security", "configuration"],
        "default_severity": Severity.LOW,
    },
}


def get_rule_help_uri(rule_id: str) -> str:
    return f"{_BASE_URL}#{rule_id}"
