# Contributing to log-fail2ban-blocker

Thank you for helping improve `log-fail2ban-blocker`.

## Development Setup

```bash
uv sync --dev
uv run ruff check .
uv run ruff format --check .
uv run pytest -v
```

## Guidelines

- Keep all firewall execution disabled (`dry_run=True`) in automated tests.
- Maintain type annotations and docstrings on public classes and functions.
- Add targeted unit tests for any new jail pattern or firewall backend.
