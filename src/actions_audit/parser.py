"""YAML workflow parser with line number tracking."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from actions_audit.models import Job, Step, Workflow


class _LineLoader(yaml.SafeLoader):
    """YAML loader that tracks line numbers for mappings."""


def _construct_mapping(loader: _LineLoader, node: yaml.MappingNode) -> dict:
    loader.flatten_mapping(node)
    mapping = dict(loader.construct_pairs(node))
    mapping["__line__"] = node.start_mark.line + 1
    return mapping


_LineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def _parse_step(raw: dict) -> Step:
    return Step(
        name=raw.get("name"),
        uses=raw.get("uses"),
        run=raw.get("run"),
        with_=raw.get("with", {}),
        env=raw.get("env", {}),
        line=raw.get("__line__", 0),
        raw=raw,
    )


def _parse_job(job_id: str, raw: dict) -> Job:
    steps_raw = raw.get("steps", [])
    steps = [_parse_step(s) for s in steps_raw if isinstance(s, dict)]
    return Job(
        id=job_id,
        name=raw.get("name"),
        permissions=raw.get("permissions"),
        steps=steps,
        env=raw.get("env", {}),
        line=raw.get("__line__", 0),
        raw=raw,
    )


def parse_workflow(path: Path) -> Workflow:
    """Parse a workflow YAML file into a Workflow object."""
    text = path.read_text(encoding="utf-8")
    return parse_workflow_string(text, path)


def parse_workflow_string(text: str, path: Path | None = None) -> Workflow:
    """Parse a workflow YAML string into a Workflow object."""
    raw = yaml.load(text, Loader=_LineLoader)
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid workflow YAML: expected mapping, got {type(raw).__name__}")

    jobs_raw = raw.get("jobs", {})
    if not isinstance(jobs_raw, dict):
        jobs_raw = {}

    jobs = [_parse_job(jid, jdata) for jid, jdata in jobs_raw.items() if isinstance(jdata, dict)]

    workflow = Workflow(
        name=raw.get("name"),
        path=path or Path("<string>"),
        on=raw.get("on", raw.get(True, {})),
        permissions=raw.get("permissions"),
        jobs=jobs,
        env=raw.get("env", {}),
        raw=raw,
    )
    _annotate_uses_comments(workflow, text)
    return workflow


def _annotate_uses_comments(workflow: Workflow, text: str) -> None:
    lines = text.splitlines()
    for job in workflow.jobs:
        for step in job.steps:
            if not step.uses:
                continue
            for offset in range(0, 20):
                line_idx = step.line - 1 + offset
                if line_idx >= len(lines):
                    break
                line = lines[line_idx]
                if not re.match(r"\s*-?\s*uses\s*:", line):
                    continue
                if step.uses not in line:
                    continue
                hash_idx = line.rfind("#")
                if hash_idx == -1:
                    break
                before = line[:hash_idx]
                if before.count('"') % 2 != 0 or before.count("'") % 2 != 0:
                    break
                step.comment = line[hash_idx + 1 :].strip()
                break
