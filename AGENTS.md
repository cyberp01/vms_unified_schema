# Repository Guidelines

## Project Structure & Module Organization
- `docs/`: Analyses and design notes (e.g., `nvd_schema_analysis.md`).
- `cve_org/`: Upstream CVE.org JSON schema files.
- `nvd/`: NVD JSON schemas and CVSS vectors.
- `memory-bank/`: Working notes to aid ideation; not a source of truth.
- No build system; repository contains documentation and JSON schemas.

## Build, Test, and Development Commands
- Validate all JSON files: `find . -name '*.json' -exec jq -e . {} +`
- Format a JSON file in-place: `jq -S . file.json > tmp && mv tmp file.json`
- Optional Markdown lint (if installed): `markdownlint docs/**/*.md`

## Coding Style & Naming Conventions
- JSON: 2-space indent, LF line endings, no trailing commas; preserve key order unless using `jq -S` intentionally. File names: `kebab-case`.
- Markdown: Use `#`, `##` headings; wrap at ~100 chars; fenced code blocks with language (e.g., ```bash, ```json). Prefer descriptive filenames like `*_analysis.md`, `*_strategy.md`.
- Paths in prose should be backticked (e.g., `nvd/cve_schema.json`).

## Testing Guidelines
- For any schema change, add or update a minimal validating sample under `docs/samples/<source>/` (e.g., `docs/samples/nvd/cve-min.json`).
- Validate samples parse with `jq` and, if available, validate against the schema with your tool of choice (e.g., `npx ajv -s nvd/cve_schema.json -d docs/samples/nvd/*.json`).
- Keep samples small and focused on the changed fields.

## Commit & Pull Request Guidelines
- Use Conventional Commits: `feat:`, `fix:`, `docs:`, `chore:` with scopes like `(nvd)`, `(cve_org)`, `(docs)`.
- PRs must include: purpose, affected files/paths, before/after snippets or sample JSON, and any validation commands run.
- Avoid drive-by reformatting; keep diffs minimal and focused.

## Security & Data Hygiene
- Do not include secrets or PII. Use public CVE IDs in examples.
- Large artifacts (>1MB) should be linked, not committed.

## Agent-Specific Instructions
- Scope: entire repository. Keep changes surgical; do not introduce new tooling or dependencies.
- Prefer `jq` and plain Bash utilities; avoid networked tools unless required.
- Never reformat unrelated files; only touch what the task requires.
