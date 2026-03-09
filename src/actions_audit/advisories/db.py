"""Advisory database update functionality."""

from __future__ import annotations

from pathlib import Path

import httpx
import yaml

ADVISORIES_FILE = Path(__file__).parent / "data" / "advisories.yml"
REMOTE_URL = "https://raw.githubusercontent.com/ndcorder/actions-audit/main/src/actions_audit/advisories/data/advisories.yml"


def update_advisories() -> int:
    """Fetch the latest advisory database from the remote source.

    Returns the number of advisories in the updated database.
    """
    try:
        resp = httpx.get(REMOTE_URL, timeout=15.0)
        resp.raise_for_status()
        data = yaml.safe_load(resp.text)
        if not isinstance(data, list):
            raise ValueError("Invalid advisory data format")
        ADVISORIES_FILE.write_text(resp.text, encoding="utf-8")
        return len(data)
    except httpx.HTTPError as e:
        raise RuntimeError(f"Failed to update advisories: {e}") from e


def get_advisory_count() -> int:
    """Return the number of advisories in the local database."""
    if not ADVISORIES_FILE.exists():
        return 0
    data = yaml.safe_load(ADVISORIES_FILE.read_text())
    return len(data) if isinstance(data, list) else 0
