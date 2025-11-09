# Technical Context

## Technology Stack
- JSON Schema (draft-07): Unified schema definition and validation
- Local upstream schemas: `cve_org/cve_schema.json`, `nvd/cvss-*.json`
- Documentation: Markdown under `docs/`
 - Samples: `docs/samples/unified/`

## Development Environment
- No runtime required for documentation phase
- Plan for schema validation tooling (TBD: language/tooling for mapping implementation)
- Local validation with `jq` for JSON syntax checks

## Dependencies
- Upstream schema references (local copies committed in repo)
- JSON Schema validator (to be selected when implementation starts)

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
