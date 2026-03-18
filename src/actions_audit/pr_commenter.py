"""Post or update PR comments with scan results."""

from __future__ import annotations

import logging

from actions_audit.github_api import GitHubClient
from actions_audit.github_context import GitHubContext

logger = logging.getLogger(__name__)

MARKER = "<!-- actions-audit -->"


class PRCommenter:
    """Post or update a PR comment containing scan results."""

    def __init__(self, ctx: GitHubContext) -> None:
        self.ctx = ctx
        self.client = GitHubClient(token=ctx.token, base_url=ctx.api_url)

    def post_or_update(self, body: str) -> None:
        """Post a new comment or update the existing one."""
        if self.ctx.pr_number is None:
            logger.warning("No PR number available; skipping comment.")
            return

        owner, repo = self.ctx.repository.split("/")
        pr = self.ctx.pr_number

        existing = self._find_existing_comment(owner, repo, pr)
        if existing is not None:
            self._update_comment(owner, repo, existing, body)
            logger.info("Updated existing PR comment %d.", existing)
        else:
            self._create_comment(owner, repo, pr, body)
            logger.info("Created new PR comment on #%d.", pr)

    def close(self) -> None:
        self.client.close()

    def _find_existing_comment(self, owner: str, repo: str, pr: int) -> int | None:
        """Find existing actions-audit comment and return its ID."""
        comments = self._list_comments(owner, repo, pr)
        for comment in comments:
            if MARKER in comment.get("body", ""):
                return comment["id"]
        return None

    def _list_comments(self, owner: str, repo: str, pr: int) -> list[dict]:
        """GET /repos/{owner}/{repo}/issues/{pr}/comments"""
        path = f"/repos/{owner}/{repo}/issues/{pr}/comments"
        data = self.client.get_json(path)
        return data if isinstance(data, list) else []

    def _create_comment(self, owner: str, repo: str, pr: int, body: str) -> None:
        """POST /repos/{owner}/{repo}/issues/{pr}/comments"""
        path = f"/repos/{owner}/{repo}/issues/{pr}/comments"
        self.client.post_json(path, {"body": body})

    def _update_comment(self, owner: str, repo: str, comment_id: int, body: str) -> None:
        """PATCH /repos/{owner}/{repo}/issues/comments/{comment_id}"""
        path = f"/repos/{owner}/{repo}/issues/comments/{comment_id}"
        self.client.patch_json(path, {"body": body})
