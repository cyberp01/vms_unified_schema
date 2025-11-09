# Technical Context

## Technology Stack
- JSON Schema (draft-07): Unified schema definition and validation
- Local upstream schemas: `cve_org/cve_schema.json`, `nvd/cvss-*.json`
- Documentation: Markdown under `docs/`
- Samples: `docs/samples/unified/`
- Tools: `tools/cve_org_to_unified.py`, `tools/fetch_and_map_cve_org.py`, `tools/nvd_to_unified.py`, `tools/fetch_and_map_nvd.py`

## Development Environment
- Python CLIs for mapping/fetching
- Plan for schema validation tooling (e.g., `ajv`)
- Local validation with `jq` for JSON syntax checks
- Network access/approval required for AWG/NVD fetches

## Dependencies
- Upstream schema references (local copies committed in repo)
- JSON Schema validator (to be selected)
- CVE.ORG AWG API for sample fetching (`https://cveawg.mitre.org/api/cve/<CVE-ID>`, ad-hoc)
- NVD API v2 for sample fetching (`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=<CVE_ID>`)

## Build & Deployment
- Artifacts: Unified JSON Schema file(s) and documentation
- Distribution: Source control; no build pipeline yet

## Testing Strategy
- Validate curated sample records against unified schema
- Unit tests for mapping rules once implementation begins
- Commands:
  - `jq -e . schemas/unified.schema.json`
  - `jq -e . docs/samples/unified/record-min.json`
  - `jq -e . docs/samples/unified/api-min.json`
  - `python3 tools/cve_org_to_unified.py cve_org/CVE-2025-9947.json | jq -e .`
  - `python3 tools/fetch_and_map_cve_org.py --count 10 --years 2022-2025 | tee fetch_summary.json`
  - `python3 tools/nvd_to_unified.py docs/samples/nvd/api-min.json | jq -e .`
  - `python3 tools/fetch_and_map_nvd.py --count 10 | tee fetch_nvd_summary.json`
  - `for f in docs/samples/unified/awg/*.unified.json; do jq -e . "$f"; done`
  - `for f in docs/samples/unified/nvd/*.unified.json; do jq -e . "$f"; done`

## Development Workflow
- Standard Git workflow with PRs and reviews
- Documentation-first approach; implementors follow mapping tables from `docs/`

## Technical Constraints
- Network access restricted; rely on local schema copies and samples
- Must adhere to JSON Schema draft-07 compatibility

## Development Tools
- Editor + JSON Schema-aware tooling (lint/validate)
- ripgrep/grep for schema analysis and rule tracing

## Environment Variables
- None currently required

## Notes
- Implementation language for mapping utilities is open (TBD)
