# Active Context

## Current Focus
Keep Memory Bank in sync with unified schema; implement and validate source mappers. CVE.org mapper is done; NVD mapper and fetcher are implemented; next focus is validator integration and sample validation.

## Recent Changes
- Implemented `schemas/unified.schema.json` (Record + API wrapper)
- Filled strategy gaps: affected product fields; CPE applicability nodes/matches; `additionalSources.provider`; credits enum; UUID relaxed; metrics.scenarios union
- Policy enforced: `state=PUBLISHED` requires ≥1 reference
- Added minimal samples: `docs/samples/unified/record-min.json`, `docs/samples/unified/api-min.json`
- Implemented CVE.org → unified mapper: `tools/cve_org_to_unified.py`
- Added AWG fetch+map utility: `tools/fetch_and_map_cve_org.py`
- Fetched and mapped 10 CVE.org records (random years 2022–2025) → saved originals under `docs/samples/cve_org/awg/` and unified outputs under `docs/samples/unified/awg/`
- Basic JSON checks performed with `jq`; summary printed to `fetch_summary.json` when running with `tee`
 - Implemented NVD → unified mapper: `tools/nvd_to_unified.py`
 - Added NVD fetch+map utility: `tools/fetch_and_map_nvd.py`
 - Fetched and mapped ≥10 NVD records (mix of recent and historical) → originals under `docs/samples/nvd/api/` and unified outputs under `docs/samples/unified/nvd/`; summary at `fetch_nvd_summary.json`

## Active Decisions
- JSON Schema draft: draft-07 (confirmed)
- Keep `weaknesses[].source` optional to accommodate CVE.org-only inputs
- Credits `type` constrained to a fixed enum (finder, reporter, analyst, coordinator, remediation_developer, tool, sponsor, other)
- CPE applicability represented as `nodes[]` with `operator`, `negate`, `matches[]`, and optional `children[]`
- `additionalSources` gains optional `provider` (orgId, shortName, dateUpdated)
- UUID accepts any RFC4122-like form (not restricted to v4)
- CVE.org metrics marked `source: "cve.org"`, `type: "Primary"`
- ADP containers mapped into `additionalSources[]` with `type: "ADP"` and preserved data

## Next Steps
- [ ] Validate outputs with a JSON Schema validator (e.g., `ajv`) across all samples
- [ ] Expand samples and edge cases (missing English description, tags merging, version ranges)
- [ ] Add KEV/vendor KB ingestion stubs (map to `cisa`/`remediation`/`additionalSources`)
- [ ] Document reference policy and dedup strategies in `docs/`
- [ ] Add simple CI task for JSON syntax + schema validation

## Blockers
- Selection/availability of JSON Schema validator (local `ajv` or equivalent)
- Availability/curation of representative sample datasets
- Network access/approval needed for API fetches; rate limiting/timeouts possible

## Questions
- Primary implementation language preference (Python/TypeScript/other)?
- Are backward mappings (unified → source) required now or later?
- Any performance constraints or batch size expectations?
- Should fetched samples be periodically refreshed or pinned to specific IDs?

## Notes
- Reference: `docs/unified_schema_strategy.md` for detailed rules
