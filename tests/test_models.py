"""Tests for data models."""

from actions_audit.models import ActionRef, Severity


class TestActionRef:
    def test_parse_standard(self):
        ref = ActionRef.parse("actions/checkout@v4")
        assert ref is not None
        assert ref.owner == "actions"
        assert ref.repo == "checkout"
        assert ref.ref == "v4"
        assert ref.full_name == "actions/checkout"

    def test_parse_sha(self):
        sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        ref = ActionRef.parse(f"actions/checkout@{sha}")
        assert ref is not None
        assert ref.is_pinned()

    def test_parse_mutable(self):
        ref = ActionRef.parse("actions/checkout@v4")
        assert ref is not None
        assert not ref.is_pinned()

    def test_parse_local_action(self):
        assert ActionRef.parse("./local-action") is None

    def test_parse_docker(self):
        assert ActionRef.parse("docker://alpine:3") is None

    def test_parse_no_at(self):
        assert ActionRef.parse("actions/checkout") is None

    def test_parse_subpath(self):
        ref = ActionRef.parse("aws-actions/configure-aws-credentials/assume-role@v4")
        assert ref is not None
        assert ref.owner == "aws-actions"
        assert ref.repo == "configure-aws-credentials"

    def test_raw_preserves_original(self):
        raw = "actions/checkout@v4"
        ref = ActionRef.parse(raw)
        assert ref is not None
        assert ref.raw == raw


class TestSeverity:
    def test_ordering(self):
        assert Severity.CRITICAL < Severity.HIGH
        assert Severity.HIGH < Severity.MEDIUM
        assert Severity.LOW < Severity.INFO
