"""Tests for the YAML workflow parser."""

import pytest

from actions_audit.parser import parse_workflow


def test_parse_basic_workflow(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo hello
""")
    assert wf.name == "CI"
    assert len(wf.jobs) == 1
    assert wf.jobs[0].id == "build"
    assert len(wf.jobs[0].steps) == 2


def test_parse_permissions(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    assert isinstance(wf.permissions, dict)
    assert wf.permissions.get("contents") == "read"


def test_parse_multiple_triggers(parse_yaml):
    wf = parse_yaml("""
name: CI
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    assert wf.trigger_events == {"push", "pull_request"}


def test_parse_trigger_dict(parse_yaml):
    wf = parse_yaml("""
name: CI
on:
  push:
    branches: [main]
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
""")
    assert "push" in wf.trigger_events
    assert "pull_request" in wf.trigger_events


def test_parse_step_with_args(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
""")
    step = wf.jobs[0].steps[0]
    assert step.uses == "actions/checkout@v4"
    assert step.with_.get("fetch-depth") == 0


def test_parse_from_file(tmp_path):
    wf_file = tmp_path / "test.yml"
    wf_file.write_text("""
name: Test
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo test
""")
    wf = parse_workflow(wf_file)
    assert wf.name == "Test"
    assert wf.path == wf_file


def test_parse_invalid_yaml(parse_yaml):
    with pytest.raises(ValueError, match="Invalid workflow YAML"):
        parse_yaml("- just a list")


def test_parse_no_jobs(parse_yaml):
    wf = parse_yaml("""
name: Empty
on: push
""")
    assert wf.jobs == []


def test_parse_job_permissions(parse_yaml):
    wf = parse_yaml("""
name: CI
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - run: echo deploy
""")
    assert wf.jobs[0].permissions is not None
