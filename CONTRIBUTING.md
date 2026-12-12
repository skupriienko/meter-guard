# Contributing (Open-Core / Commercial Track)

Thank you for your interest in contributing.

## Development Setup

```bash
python -m pip install -e ".[dev]"
make verify
```

## Licensing & Commercial Terms

- Core open-source components follow the repository `LICENSE`.
- Commercial/enterprise usage is governed by `COMMERCIAL_LICENSE.md` and `SLA.md` when present.
- All contributions must pass `ruff check`, `mypy`, `pytest`, and OPSEC hygiene scans.
