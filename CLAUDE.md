# actions-audit — Project Conventions

## Code Style
- Python 3.10+ (use `X | Y` union syntax, not `Union[X, Y]`)
- Ruff for linting and formatting (line-length 100)
- Type hints on all public function signatures
- No docstrings on internal/private helpers unless non-obvious

## Project Structure
- `src/actions_audit/` — main package
- `src/actions_audit/rules/` — detection rules (one file per rule category)
- `src/actions_audit/formatters/` — output formatters (text, json, sarif, markdown)
- `tests/` — pytest test suite

## Commit Format
- `feat:` new feature
- `fix:` bug fix
- `test:` adding/updating tests
- `docs:` documentation
- `refactor:` code cleanup
- `chore:` tooling, deps, config

## Test Patterns
- Tests mirror source structure: `test_<module>.py`
- Use `tmp_path` fixture for filesystem tests
- Use inline YAML strings for workflow fixtures
- No network calls in tests — mock `httpx` responses

## Architecture
- Rules are functions: `def check(workflow: Workflow) -> list[Finding]`
- All rules registered in `rules/registry.py`
- Scanner orchestrates: parse → run rules → format output
- Models in `models.py` using dataclasses
