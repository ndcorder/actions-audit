"""Tests for GitHub API client robustness: retry, rate limiting, ETag, auth."""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import httpx

from actions_audit.github_api import GitHubClient


def _mock_response(
    status_code: int = 200,
    json_data: dict | None = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    """Create a mock httpx.Response."""
    resp = MagicMock(spec=httpx.Response)
    resp.status_code = status_code
    resp.json.return_value = json_data or {}
    resp.headers = httpx.Headers(headers or {})
    return resp


class TestRetry:
    def test_retry_on_500_then_success(self) -> None:
        """Should retry on 500 and succeed when next attempt returns 200."""
        client = GitHubClient(token="test-token")
        resp_500 = _mock_response(500)
        resp_200 = _mock_response(200, json_data={"is_verified": True})

        with patch.object(client._client, "get", side_effect=[resp_500, resp_200]):
            with patch("actions_audit.github_api.time.sleep"):
                result = client.is_verified_org("test-org")

        assert result is True

    def test_retry_exhausted_returns_none(self) -> None:
        """After 3 failures, should return None."""
        client = GitHubClient(token="test-token")
        resp_500 = _mock_response(500)

        with patch.object(client._client, "get", return_value=resp_500):
            with patch("actions_audit.github_api.time.sleep"):
                result = client._get("/test")

        assert result is None

    def test_retry_on_http_error(self) -> None:
        """Should retry on httpx.HTTPError and succeed."""
        client = GitHubClient(token="test-token")
        resp_200 = _mock_response(200, json_data={"ok": True})

        with patch.object(
            client._client,
            "get",
            side_effect=[httpx.ConnectError("connection refused"), resp_200],
        ):
            with patch("actions_audit.github_api.time.sleep"):
                result = client._get("/test")

        assert result == {"ok": True}

    def test_no_retry_on_403_rate_limit(self) -> None:
        """Should NOT retry when 403 is a rate limit response."""
        client = GitHubClient(token="test-token")
        resp_403 = _mock_response(
            403,
            headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "9999999999"},
        )

        with patch.object(client._client, "get", return_value=resp_403) as mock_get:
            result = client._get("/test")

        assert result is None
        assert mock_get.call_count == 1  # no retries


class TestETagCaching:
    def test_etag_stored_and_sent(self) -> None:
        """First request stores ETag; second sends If-None-Match."""
        client = GitHubClient(token="test-token")
        resp_200 = _mock_response(
            200,
            json_data={"data": "value"},
            headers={"ETag": '"abc123"'},
        )
        resp_304 = _mock_response(304)

        with patch.object(client._client, "get", side_effect=[resp_200, resp_304]) as mock_get:
            result1 = client._get("/test")
            result2 = client._get("/test")

        assert result1 == {"data": "value"}
        assert result2 == {"data": "value"}  # returned from cache
        # Second call should include If-None-Match
        second_call_headers = mock_get.call_args_list[1][1].get("headers", {})
        assert second_call_headers.get("If-None-Match") == '"abc123"'

    def test_etag_cache_miss_updates(self) -> None:
        """If server returns 200 after a conditional request, update cache."""
        client = GitHubClient(token="test-token")
        resp_first = _mock_response(
            200,
            json_data={"version": 1},
            headers={"ETag": '"v1"'},
        )
        resp_second = _mock_response(
            200,
            json_data={"version": 2},
            headers={"ETag": '"v2"'},
        )

        with patch.object(client._client, "get", side_effect=[resp_first, resp_second]):
            result1 = client._get("/test")
            result2 = client._get("/test")

        assert result1 == {"version": 1}
        assert result2 == {"version": 2}
        assert client._etags["/test"] == '"v2"'


class TestRateLimitWarning:
    def test_rate_limit_low_warning(self, caplog) -> None:
        """Should log warning when rate limit remaining < 10."""
        client = GitHubClient(token="test-token")
        resp = _mock_response(
            200,
            json_data={"ok": True},
            headers={"X-RateLimit-Remaining": "5"},
        )

        with patch.object(client._client, "get", return_value=resp):
            with caplog.at_level(logging.WARNING, logger="actions_audit.github_api"):
                client._get("/test")

        assert any("rate limit low" in r.message.lower() for r in caplog.records)

    def test_rate_limit_exhausted_warning(self, caplog) -> None:
        """Should log warning when rate limit remaining == 0."""
        client = GitHubClient(token="test-token")
        resp = _mock_response(
            403,
            headers={
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": "9999999999",
            },
        )

        with patch.object(client._client, "get", return_value=resp):
            with caplog.at_level(logging.WARNING, logger="actions_audit.github_api"):
                client._get("/test")

        assert any("rate limit exhausted" in r.message.lower() for r in caplog.records)


class TestAuthWarning:
    def test_401_warns_invalid_token(self, caplog) -> None:
        """Should log warning on 401 about invalid token."""
        client = GitHubClient(token="bad-token")
        resp = _mock_response(401)

        with patch.object(client._client, "get", return_value=resp):
            with caplog.at_level(logging.WARNING, logger="actions_audit.github_api"):
                result = client._get("/test")

        assert result is None
        assert any("401" in r.message for r in caplog.records)

    def test_403_without_token_suggests_setting_it(self, caplog) -> None:
        """Should suggest setting GITHUB_TOKEN on 403 without token."""
        client = GitHubClient(token=None)
        client.token = None
        resp = _mock_response(403)

        with patch.object(client._client, "get", return_value=resp):
            with caplog.at_level(logging.WARNING, logger="actions_audit.github_api"):
                result = client._get("/test")

        assert result is None
        assert any("GITHUB_TOKEN" in r.message for r in caplog.records)
