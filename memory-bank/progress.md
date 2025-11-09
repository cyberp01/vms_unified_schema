# Progress

## What Works
- Source schema analysis for CVE.org and NVD documented
- Unified schema strategy defined with mapping, normalization, and deduplication rules
- Unified JSON Schema implemented at `schemas/unified.schema.json` (Record + API wrapper)
- Minimal samples added under `docs/samples/unified/` and JSON-validated with `jq`
- Local copies of upstream schemas present under `cve_org/` and `nvd/`
- CVE.org → unified mapper implemented (`tools/cve_org_to_unified.py`) and exercised
- Random 10 CVE.org records fetched via AWG and mapped: originals at `docs/samples/cve_org/awg/`, unified at `docs/samples/unified/awg/`

## In Progress
- Updating Memory Bank to guide implementation
- Planning/setting up NVD mapper and schema validation tooling

## Planned
- Implement NVD → unified mapper
- Build validation suite with curated sample records (ajv/other validator)
- Provide examples and migration utilities
- Add KEV/vendor KB support and dedup policies validation

## Known Issues
- None identified yet; pending real data testing
- Need explicit mapping for `vulnStatus` → unified `state` values
- No automated JSON Schema validation wired yet (only `jq` syntax checks)
- AWG fetch can time out; script includes max attempts and small delays
- Some CVE.org records may lack English descriptions or references; unified schema requires English description and PUBLISHED → ≥1 reference

## Completed Features
- Documentation: `docs/cve_org_schema_analysis.md`, `docs/nvd_schema_analysis.md`, `docs/unified_schema_strategy.md`
- Unified schema with: enhanced affected products, CPE applicability graph, additionalSources.provider, credits enum, UUID relaxed, metrics.scenarios union
- Samples: `docs/samples/unified/record-min.json`, `docs/samples/unified/api-min.json`
- Tools: `tools/cve_org_to_unified.py`, `tools/fetch_and_map_cve_org.py`

## Next Milestones
- MVP mappers (CVE.org/NVD → unified): TBD
- Validator integration (ajv/alternative) with CI-ready commands: TBD
- Automated validation of all samples (syntax + schema + key presence): TBD

## Current Status
Schema implemented, CVE.org mapper done, initial random sample set fetched and mapped. Next: NVD mapper and validator integration.

## Notes
- Work offline with local schemas due to restricted network access
