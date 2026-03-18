"""Tests for GitHub integration: context detection, PR comments, diff-aware scanning."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from actions_audit.formatters.github_pr import MARKER, format_github_pr
from actions_audit.github_context import GitHubContext
from actions_audit.models import Finding, RuleID, Severity
from actions_audit.pr_commenter import PRCommenter
from actions_audit.scanner import get_changed_workflows


def _make_finding(
    rule_id: RuleID = RuleID.MUTABLE_TAG,
    severity: Severity = Severity.HIGH,
    message: str = "test finding",
    line: int = 10,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        message=message,
        file=Path("ci.yml"),
        line=line,
    )


class TestGitHubContextFromEnv:
    def test_returns_none_outside_actions(self, monkeypatch) -> None:
        monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
        assert GitHubContext.from_env() is None

    def test_returns_none_when_false(self, monkeypatch) -> None:
        monkeypatch.setenv("GITHUB_ACTIONS", "false")
        assert GitHubContext.from_env() is None

    def test_detects_actions_env(self, monkeypatch) -> None:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
        monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
        monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
        monkeypatch.setenv("GITHUB_SHA", "abc123")
        monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
        monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
        monkeypatch.setenv("GITHUB_API_URL", "https://api.github.com")
        monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)

        ctx = GitHubContext.from_env()
        assert ctx is not None
        assert ctx.token == "ghp_test123"
        assert ctx.repository == "owner/repo"
        assert ctx.event_name == "push"
        assert ctx.sha == "abc123"
        assert ctx.pr_number is None

    def test_parses_pr_number_from_event_path(self, monkeypatch, tmp_path) -> None:
        event_file = tmp_path / "event.json"
        event_file.write_text(json.dumps({"pull_request": {"number": 42}}))

        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("GITHUB_TOKEN", "tok")
        monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
        monkeypatch.setenv("GITHUB_EVENT_NAME", "pull_request")
        monkeypatch.setenv("GITHUB_SHA", "deadbeef")
        monkeypatch.setenv("GITHUB_REF", "refs/pull/42/merge")
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_file))

        ctx = GitHubContext.from_env()
        assert ctx is not None
        assert ctx.pr_number == 42

    def test_handles_missing_event_path(self, monkeypatch) -> None:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("GITHUB_EVENT_PATH", "/nonexistent/path.json")
        monkeypatch.setenv("GITHUB_TOKEN", "tok")
        monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
        monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
        monkeypatch.setenv("GITHUB_SHA", "abc")
        monkeypatch.setenv("GITHUB_REF", "refs/heads/main")

        ctx = GitHubContext.from_env()
        assert ctx is not None
        assert ctx.pr_number is None

    def test_defaults_for_ghes(self, monkeypatch) -> None:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("GITHUB_TOKEN", "tok")
        monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
        monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
        monkeypatch.setenv("GITHUB_SHA", "abc")
        monkeypatch.setenv("GITHUB_REF", "refs/heads/main")
        monkeypatch.setenv("GITHUB_SERVER_URL", "https://ghes.example.com")
        monkeypatch.setenv("GITHUB_API_URL", "https://ghes.example.com/api/v3")
        monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)

        ctx = GitHubContext.from_env()
        assert ctx is not None
        assert ctx.server_url == "https://ghes.example.com"
        assert ctx.api_url == "https://ghes.example.com/api/v3"


class TestGitHubPRFormatter:
    def test_no_findings(self) -> None:
        result = format_github_pr([])
        assert MARKER in result
        assert "No security findings detected" in result

    def test_with_findings(self) -> None:
        findings = [
            _make_finding(RuleID.PR_TARGET_CHECKOUT, Severity.CRITICAL, "critical issue", 15),
            _make_finding(RuleID.MUTABLE_TAG, Severity.HIGH, "high issue", 22),
            _make_finding(RuleID.MISSING_PERMISSIONS, Severity.MEDIUM, "medium issue", 1),
        ]
        result = format_github_pr(findings)
        assert MARKER in result
        assert "Found 3 findings" in result
        assert "1 critical" in result
        assert "1 high" in result
        assert "1 medium" in result
        assert "<details>" in result
        assert "CRITICAL" in result
        assert "pr-target-checkout" in result

    def test_marker_is_first_line(self) -> None:
        result = format_github_pr([])
        assert result.startswith(MARKER)

    def test_pipe_in_message_escaped(self) -> None:
        finding = _make_finding(message="uses foo|bar action")
        result = format_github_pr([finding])
        assert "foo\\|bar" in result


class TestPRCommenter:
    def _make_ctx(self, pr: int = 1) -> GitHubContext:
        return GitHubContext(
            token="test-token",
            repository="owner/repo",
            event_name="pull_request",
            pr_number=pr,
            sha="abc",
            ref="refs/pull/1/merge",
            server_url="https://github.com",
            api_url="https://api.github.com",
        )

    def test_creates_new_comment_when_none_exists(self) -> None:
        ctx = self._make_ctx()
        commenter = PRCommenter(ctx)
        commenter.client = MagicMock()
        commenter.client.get_json.return_value = []
        commenter.client.post_json.return_value = {"id": 1}

        commenter.post_or_update("test body")

        commenter.client.get_json.assert_called_once_with("/repos/owner/repo/issues/1/comments")
        commenter.client.post_json.assert_called_once_with(
            "/repos/owner/repo/issues/1/comments", {"body": "test body"}
        )

    def test_updates_existing_comment(self) -> None:
        ctx = self._make_ctx()
        commenter = PRCommenter(ctx)
        commenter.client = MagicMock()
        commenter.client.get_json.return_value = [
            {"id": 99, "body": "unrelated"},
            {"id": 100, "body": f"{MARKER}\nold results"},
        ]
        commenter.client.patch_json.return_value = {"id": 100}

        commenter.post_or_update("new body")

        commenter.client.patch_json.assert_called_once_with(
            "/repos/owner/repo/issues/comments/100", {"body": "new body"}
        )
        commenter.client.post_json.assert_not_called()

    def test_skips_when_no_pr_number(self) -> None:
        ctx = self._make_ctx()
        ctx.pr_number = None
        commenter = PRCommenter(ctx)
        commenter.client = MagicMock()

        commenter.post_or_update("body")

        commenter.client.get_json.assert_not_called()


class TestDiffAwareScanning:
    def test_returns_changed_files(self, tmp_path) -> None:
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = ".github/workflows/ci.yml\n.github/workflows/deploy.yml\n"

        with patch("actions_audit.scanner.subprocess.run", return_value=mock_result):
            result = get_changed_workflows(tmp_path, "origin/main")

        assert result is not None
        assert tmp_path / ".github/workflows/ci.yml" in result
        assert tmp_path / ".github/workflows/deploy.yml" in result

    def test_returns_none_on_git_failure(self, tmp_path) -> None:
        mock_result = MagicMock()
        mock_result.returncode = 128

        with patch("actions_audit.scanner.subprocess.run", return_value=mock_result):
            result = get_changed_workflows(tmp_path, "origin/main")

        assert result is None

    def test_returns_none_when_git_not_found(self, tmp_path) -> None:
        with patch("actions_audit.scanner.subprocess.run", side_effect=FileNotFoundError):
            result = get_changed_workflows(tmp_path, "origin/main")

        assert result is None

    def test_empty_diff_returns_empty_set(self, tmp_path) -> None:
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = ""

        with patch("actions_audit.scanner.subprocess.run", return_value=mock_result):
            result = get_changed_workflows(tmp_path, "origin/main")

        assert result is not None
        assert len(result) == 0
