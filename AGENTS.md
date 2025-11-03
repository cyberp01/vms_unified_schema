# Repository Guidelines

> This repo hosts shared “unified schema” artifacts and supporting code. Keep changes predictable, reviewable, and backward-compatible.

## Project Structure & Module Organization
- `schemas/` — JSON/YAML schemas, organized by domain and version (e.g., `schemas/events/v1/alert.schema.json`).
- `src/` — source utilities for schema loading/validation (e.g., `src/unified_schema/validator.py`).
- `tests/` — unit/integration tests mirroring structure of `schemas/` and `src/`.
- `scripts/` — helper scripts (e.g., validation, conversion, release).
- `docs/` — human-readable references and changelogs.

If a folder is missing, create it following the pattern above.

## Build, Test, and Development Commands
- Install deps: `pip install -e .[dev]` or `poetry install` (if `pyproject.toml` exists).
- Lint: `ruff check .` (fallback: `flake8 .`).
- Format: `black .` (or `ruff format .`).
- Test: `pytest -q` (adds coverage with `pytest --cov`).
- Validate all schemas: `python -m unified_schema.validate schemas/` (or `scripts/validate_schemas.sh`).
- Makefile (if present): `make lint`, `make test`, `make validate`, `make fmt`.

## Coding Style & Naming Conventions
- Python 3.10+ preferred; 4-space indentation.
- Filenames: `snake_case.py`; packages under `src/unified_schema/`.
- Schemas: `*.schema.json|yaml`; versioned directories `v{major}`; avoid breaking changes within a major.
- Keep functions small; pure utilities over side effects. Type hints required for public APIs.

## Testing Guidelines
- Use `pytest`; mirror file names: `tests/<path>/test_<name>.py`.
- Add tests for every new schema and validator rule.
- Minimum coverage 90% for validator logic; include negative cases (invalid payloads).
- Run `pytest -q` locally before opening PRs.

## Commit & Pull Request Guidelines
- Commits: conventional style (`feat:`, `fix:`, `docs:`, `chore:`). Example: `feat(events): add host isolation event v1`.
- PRs must include: clear description, linked issue, summary of schema impact, and test evidence (output/coverage). For schema changes, update `docs/CHANGELOG.md`.

## Security & Configuration Tips
- Never commit secrets or real data. Use redacted samples under `tests/fixtures/`.
- Validate third-party contributions against JSON Schema Draft you support (note version in docs).

## Agent-Specific Instructions
- Keep edits minimal and scoped; follow existing patterns.
- Prefer `rg` to search; read files in ≤250-line chunks.
- Use `apply_patch` for changes; do not add license headers.
