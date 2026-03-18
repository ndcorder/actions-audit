"""GitHub REST API client with caching, retry, and rate-limit awareness."""

from __future__ import annotations

import logging
import os
import time

import httpx

logger = logging.getLogger(__name__)

_MAX_RETRIES = 3
_BACKOFF_BASE = 1.0


class GitHubClient:
    """Client for GitHub REST API with response caching."""

    def __init__(self, token: str | None = None, base_url: str = "https://api.github.com") -> None:
        self.token = token or os.environ.get("GITHUB_TOKEN")
        self._base_url = base_url
        headers = {"Accept": "application/vnd.github.v3+json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        self._client = httpx.Client(
            base_url=base_url,
            headers=headers,
            timeout=10.0,
        )
        self._cache: dict[str, dict] = {}
        self._etags: dict[str, str] = {}

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _check_rate_limit(self, resp: httpx.Response) -> None:
        """Inspect rate-limit headers and log warnings when running low."""
        remaining_hdr = resp.headers.get("X-RateLimit-Remaining")
        if remaining_hdr is None:
            return
        try:
            remaining = int(remaining_hdr)
        except ValueError:
            return

        if remaining == 0:
            reset_hdr = resp.headers.get("X-RateLimit-Reset")
            if reset_hdr:
                try:
                    reset_ts = int(reset_hdr)
                    wait_seconds = max(0, reset_ts - int(time.time()))
                    logger.warning(
                        "GitHub rate limit exhausted. Resets in %d seconds.",
                        wait_seconds,
                    )
                except ValueError:
                    logger.warning("GitHub rate limit exhausted.")
            else:
                logger.warning("GitHub rate limit exhausted.")
        elif remaining < 10:
            logger.warning("GitHub rate limit low: %d requests remaining.", remaining)

    def _is_rate_limited(self, resp: httpx.Response) -> bool:
        """Return True if the response is a 403 caused by rate limiting."""
        if resp.status_code != 403:
            return False
        remaining_hdr = resp.headers.get("X-RateLimit-Remaining")
        if remaining_hdr is None:
            return False
        try:
            return int(remaining_hdr) == 0
        except ValueError:
            return False

    def _request_with_retry(self, path: str, headers: dict[str, str]) -> httpx.Response | None:
        """Execute a GET with exponential-backoff retry on transient errors."""
        last_resp: httpx.Response | None = None
        for attempt in range(_MAX_RETRIES):
            try:
                resp = self._client.get(path, headers=headers)
                last_resp = resp
                self._check_rate_limit(resp)

                # Auth feedback
                if resp.status_code == 401:
                    logger.warning("GitHub API returned 401: token may be invalid.")
                    return resp
                if resp.status_code == 403:
                    if not self.token:
                        logger.warning(
                            "GitHub API returned 403. Set GITHUB_TOKEN for authenticated access."
                        )
                    if self._is_rate_limited(resp):
                        return resp
                    return resp

                # Retry on server errors
                if resp.status_code >= 500:
                    if attempt < _MAX_RETRIES - 1:
                        delay = _BACKOFF_BASE * (2**attempt)
                        logger.warning(
                            "GitHub API returned %d, retrying in %.1fs (attempt %d/%d).",
                            resp.status_code,
                            delay,
                            attempt + 1,
                            _MAX_RETRIES,
                        )
                        time.sleep(delay)
                        continue
                    return resp

                return resp

            except httpx.HTTPError as exc:
                last_resp = None
                if attempt < _MAX_RETRIES - 1:
                    delay = _BACKOFF_BASE * (2**attempt)
                    logger.warning(
                        "GitHub API request failed (%s), retrying in %.1fs (attempt %d/%d).",
                        exc,
                        delay,
                        attempt + 1,
                        _MAX_RETRIES,
                    )
                    time.sleep(delay)
                else:
                    logger.warning(
                        "GitHub API request failed after %d attempts: %s",
                        _MAX_RETRIES,
                        exc,
                    )

        return last_resp

    def _get(self, path: str) -> dict | None:
        extra_headers: dict[str, str] = {}
        if path in self._etags:
            extra_headers["If-None-Match"] = self._etags[path]

        resp = self._request_with_retry(path, extra_headers)
        if resp is None:
            return None

        if resp.status_code == 304:
            return self._cache.get(path)

        if resp.status_code == 200:
            data = resp.json()
            self._cache[path] = data
            etag = resp.headers.get("ETag")
            if etag:
                self._etags[path] = etag
            return data

        return None

    def get_json(self, path: str) -> dict | list | None:
        """GET a JSON endpoint, returning the parsed response."""
        return self._get(path)

    def post_json(self, path: str, data: dict) -> dict | None:
        """POST JSON data to an endpoint."""
        return self._mutate("POST", path, data)

    def patch_json(self, path: str, data: dict) -> dict | None:
        """PATCH JSON data to an endpoint."""
        return self._mutate("PATCH", path, data)

    def _mutate(self, method: str, path: str, data: dict) -> dict | None:
        """Execute a POST or PATCH request with retry on transient errors."""
        last_resp: httpx.Response | None = None
        for attempt in range(_MAX_RETRIES):
            try:
                resp = self._client.request(method, path, json=data)
                last_resp = resp
                self._check_rate_limit(resp)

                if resp.status_code in (401, 403):
                    logger.warning("GitHub API %s %s returned %d.", method, path, resp.status_code)
                    return None

                if resp.status_code >= 500:
                    if attempt < _MAX_RETRIES - 1:
                        delay = _BACKOFF_BASE * (2**attempt)
                        logger.warning(
                            "GitHub API %s returned %d, retrying in %.1fs.",
                            method,
                            resp.status_code,
                            delay,
                        )
                        time.sleep(delay)
                        continue
                    return None

                if resp.status_code in (200, 201):
                    return resp.json()
                return None

            except httpx.HTTPError as exc:
                last_resp = None
                if attempt < _MAX_RETRIES - 1:
                    delay = _BACKOFF_BASE * (2**attempt)
                    logger.warning(
                        "GitHub API %s failed (%s), retrying in %.1fs.",
                        method,
                        exc,
                        delay,
                    )
                    time.sleep(delay)
                else:
                    logger.warning(
                        "GitHub API %s failed after %d attempts: %s",
                        method,
                        _MAX_RETRIES,
                        exc,
                    )

        return last_resp.json() if last_resp and last_resp.status_code in (200, 201) else None

    def is_verified_org(self, owner: str) -> bool:
        """Check if an org is verified on GitHub."""
        data = self._get(f"/orgs/{owner}")
        if data is None:
            return False
        return bool(data.get("is_verified", False))

    def resolve_ref_to_sha(self, owner: str, repo: str, ref: str) -> str | None:
        """Resolve a tag/branch ref to a commit SHA."""
        data = self._get(f"/repos/{owner}/{repo}/git/ref/tags/{ref}")
        if data and "object" in data:
            obj = data["object"]
            if obj.get("type") == "tag":
                tag_data = self._get(obj["url"].replace("https://api.github.com", ""))
                if tag_data and "object" in tag_data:
                    return tag_data["object"].get("sha")
            return obj.get("sha")
        data = self._get(f"/repos/{owner}/{repo}/git/ref/heads/{ref}")
        if data and "object" in data:
            return data["object"].get("sha")
        return None
