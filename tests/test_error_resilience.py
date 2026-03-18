"""Error resilience tests — scanner should handle malformed input gracefully."""

from __future__ import annotations

import logging
from pathlib import Path

from actions_audit.parser import parse_workflow_string
from actions_audit.scanner import scan_directory


def test_malformed_yaml_skipped(tmp_path, caplog):
    """Scanner should skip malformed YAML with a warning, not crash."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "good.yml").write_text(
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
    )
    (wf_dir / "bad.yml").write_text("on: push\njobs:\n  a:\n    - this is not valid: [")
    with caplog.at_level(logging.WARNING):
        findings = scan_directory(tmp_path)
    # Should have findings from good.yml (at minimum missing-permissions)
    assert any(f.file.name == "good.yml" for f in findings)
    # Should have logged a warning about bad.yml
    assert any("bad.yml" in r.message for r in caplog.records)


def test_empty_workflow_file(tmp_path, caplog):
    """Empty YAML file should be skipped gracefully."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "empty.yml").write_text("")
    with caplog.at_level(logging.WARNING):
        findings = scan_directory(tmp_path)
    assert findings == [] or all(f.file.name != "empty.yml" for f in findings)


def test_binary_file_in_workflows_dir(tmp_path, caplog):
    """Non-YAML binary content in a .yml file should be skipped."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "binary.yml").write_bytes(b"\x00\x01\x02\xff\xfe\xfd" * 100)
    with caplog.at_level(logging.WARNING):
        findings = scan_directory(tmp_path)
    assert findings == [] or all(f.file.name != "binary.yml" for f in findings)


def test_workflow_missing_jobs_key(tmp_path, caplog):
    """YAML file without 'jobs' key should be handled."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "nojobs.yml").write_text("on: push\nname: No Jobs Workflow\n")
    with caplog.at_level(logging.WARNING):
        findings = scan_directory(tmp_path)
    # Should not crash; may produce findings (like missing-permissions) or be empty
    assert isinstance(findings, list)


def test_workflow_with_null_steps(tmp_path, caplog):
    """Job with null/missing steps should not crash rules."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "nullsteps.yml").write_text(
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
    )
    with caplog.at_level(logging.WARNING):
        findings = scan_directory(tmp_path)
    assert isinstance(findings, list)


def test_symlink_workflow(tmp_path, caplog):
    """Symlinked workflow files should be handled."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    real_file = tmp_path / "real.yml"
    real_file.write_text(
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
    )
    (wf_dir / "linked.yml").symlink_to(real_file)
    with caplog.at_level(logging.WARNING):
        findings = scan_directory(tmp_path)
    assert isinstance(findings, list)


def test_deeply_nested_matrix(tmp_path):
    """Deeply nested matrix/include structures shouldn't cause recursion issues."""
    yaml_str = """
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
        python: ["3.10", "3.11", "3.12"]
        include:
          - os: ubuntu-latest
            python: "3.10"
            extra:
              nested:
                deeply:
                  value: test
        exclude:
          - os: macos-latest
            python: "3.10"
    steps:
      - run: echo ${{ matrix.os }}
"""
    wf = parse_workflow_string(yaml_str, Path("test.yml"))
    assert len(wf.jobs) == 1


def test_unicode_in_workflow(tmp_path):
    """Unicode characters in workflow names, comments, etc. should be handled."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "unicode.yml").write_text(
        'name: "テスト CI 🚀"\non: push\njobs:\n'
        "  build:\n    runs-on: ubuntu-latest\n"
        '    steps:\n      - run: echo "Ünïcödé ✓"\n',
        encoding="utf-8",
    )
    findings = scan_directory(tmp_path)
    assert isinstance(findings, list)


def test_yaml_with_only_comments(tmp_path, caplog):
    """YAML file with only comments should be skipped."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "comments.yml").write_text("# This is just a comment\n# Nothing here\n")
    with caplog.at_level(logging.WARNING):
        findings = scan_directory(tmp_path)
    assert isinstance(findings, list)


def test_workflow_jobs_as_list(tmp_path, caplog):
    """YAML where jobs is a list instead of a mapping should not crash."""
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "listjobs.yml").write_text("on: push\njobs:\n  - name: not-a-mapping\n")
    with caplog.at_level(logging.WARNING):
        findings = scan_directory(tmp_path)
    assert isinstance(findings, list)
