"""Performance benchmarks for the scanner."""

from __future__ import annotations

import time

import pytest

from actions_audit.scanner import scan_directory

_TEMPLATE = """\
name: workflow-{i}
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "Building workflow {i}"
"""


@pytest.mark.slow
def test_scan_100_workflows_under_5_seconds(tmp_path) -> None:
    """Scanning 100 workflow files should complete in under 5 seconds."""
    workflows_dir = tmp_path / ".github" / "workflows"
    workflows_dir.mkdir(parents=True)
    for i in range(100):
        (workflows_dir / f"workflow-{i}.yml").write_text(_TEMPLATE.format(i=i))
    start = time.monotonic()
    findings = scan_directory(tmp_path)
    elapsed = time.monotonic() - start
    assert elapsed < 5.0, f"Scan took {elapsed:.1f}s, expected < 5s"
    assert len(findings) > 0  # sanity: should find mutable-tag at minimum
