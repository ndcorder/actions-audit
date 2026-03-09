"""Check if action creators are verified GitHub organizations."""

from __future__ import annotations

from actions_audit.github_api import GitHubClient
from actions_audit.models import ActionRef, Finding, RuleID, Severity, Workflow

KNOWN_VERIFIED = {
    "actions",
    "github",
    "azure",
    "aws-actions",
    "google-github-actions",
    "docker",
    "hashicorp",
    "codecov",
    "pypa",
    "ruby",
    "gradle",
    "cachix",
}


def check(workflow: Workflow, client: GitHubClient | None = None) -> list[Finding]:
    findings: list[Finding] = []
    seen_owners: dict[str, bool] = {}

    for job in workflow.jobs:
        for step in job.steps:
            if not step.uses:
                continue
            ref = ActionRef.parse(step.uses)
            if ref is None:
                continue

            owner = ref.owner.lower()
            if owner in seen_owners:
                is_verified = seen_owners[owner]
            elif owner in KNOWN_VERIFIED:
                is_verified = True
                seen_owners[owner] = True
            elif client:
                is_verified = client.is_verified_org(owner)
                seen_owners[owner] = is_verified
            else:
                is_verified = owner in KNOWN_VERIFIED
                seen_owners[owner] = is_verified

            if not is_verified:
                findings.append(
                    Finding(
                        rule_id=RuleID.UNVERIFIED_CREATOR,
                        severity=Severity.LOW,
                        message=(
                            f"Action '{ref.raw}' is from unverified creator '{ref.owner}'. "
                            f"Unverified actions may pose supply chain risks."
                        ),
                        file=workflow.path,
                        line=step.line,
                        action_ref=ref,
                        fix_suggestion=(
                            f"Consider using a verified alternative or audit the source "
                            f"code at https://github.com/{ref.full_name}."
                        ),
                    )
                )

    return findings
