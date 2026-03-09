"""GitHub REST API client with caching."""

from __future__ import annotations

import os
from functools import lru_cache

import httpx


class GitHubClient:
    """Client for GitHub REST API with response caching."""

    def __init__(self, token: str | None = None) -> None:
        self.token = token or os.environ.get("GITHUB_TOKEN")
        headers = {"Accept": "application/vnd.github.v3+json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        self._client = httpx.Client(
            base_url="https://api.github.com",
            headers=headers,
            timeout=10.0,
        )
        self._cache: dict[str, dict] = {}

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _get(self, path: str) -> dict | None:
        if path in self._cache:
            return self._cache[path]
        try:
            resp = self._client.get(path)
            if resp.status_code == 200:
                data = resp.json()
                self._cache[path] = data
                return data
        except httpx.HTTPError:
            pass
        return None

    @lru_cache(maxsize=256)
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
