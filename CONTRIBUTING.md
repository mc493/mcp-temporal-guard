# Contributing to mcp-temporal-guard

Contributions that strengthen fail-closed guarantees, add temporal predicate tests, or improve MCP server integration examples are welcome.

## Development Setup

```bash
git clone https://github.com/mc493/mcp-temporal-guard.git
cd mcp-temporal-guard
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Verification Before Opening a Pull Request

Every pull request must pass unit tests and static linting with zero errors:

```bash
pytest
python3 -m unittest discover -s tests -v
ruff check src tests
```

## Pull Request Guidelines

- Follow **Conventional Commits** (`feat(policy): ...`, `fix(jail): ...`, `test(replay): ...`, `docs(readme): ...`).
- Preserve **zero third-party runtime dependencies** (Python standard library only) so the Trusted Computing Base remains small and auditable.
- Every bug fix or security hardening change must include a deterministic regression test in `tests/`.
