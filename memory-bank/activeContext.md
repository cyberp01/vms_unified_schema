# Active Context

## Current Focus
Keep Memory Bank in sync with implemented unified JSON Schema and prepare mapping adapters and validation suite.

## Recent Changes
- Implemented `schemas/unified.schema.json` supporting Record + API wrapper
- Filled gaps per strategy: affected product fields, CPE applicability nodes/matches,
  additionalSources.provider metadata, credits type enum, UUID pattern relaxed,
  metrics.scenarios accepting strings or localized descriptions
- Enforced policy: `state=PUBLISHED` requires at least one reference
- Added minimal samples: `docs/samples/unified/record-min.json`, `docs/samples/unified/api-min.json`
- Verified JSON well-formedness locally with `jq`

## Active Decisions
- JSON Schema draft: draft-07 (confirmed)
- Keep `weaknesses[].source` optional to accommodate CVE.org-only inputs
- Credits `type` constrained to a fixed enum (finder, reporter, analyst, coordinator, remediation_developer, tool, sponsor, other)
- CPE applicability represented as `nodes[]` with `operator`, `negate`, `matches[]`, and optional `children[]`
- `additionalSources` gains optional `provider` (orgId, shortName, dateUpdated)
- UUID accepts any RFC4122-like form (not restricted to v4)

## Next Steps
- [ ] Implement mapping adapters (CVE.org → unified, NVD → unified)
- [ ] Add KEV/vendor KB ingestion stubs mapping into `cisa`/`remediation`/`additionalSources`
- [ ] Validate with a JSON Schema validator (e.g., ajv) in addition to `jq`
- [ ] Expand curated samples and edge cases (CWE normalization, tags, versions)
- [ ] Document reference policy and dedup strategies in README or docs/

## Blockers
- Decision on implementation language and validation library
- Availability/curation of representative sample datasets

## Questions
- Primary implementation language preference (Python/TypeScript/other)?
- Are backward mappings (unified → source) required now or later?
- Any performance constraints or batch size expectations?

## Notes
- Reference: `docs/unified_schema_strategy.md` for detailed rules
