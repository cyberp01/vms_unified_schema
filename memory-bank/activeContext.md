# Active Context

## Current Focus
Align the Memory Bank with the unified CVE schema strategy and prepare for defining the unified JSON Schema and mapping utilities.

## Recent Changes
- Authored schema analysis docs for CVE.org and NVD
- Defined unified schema strategy with mapping/normalization/deduplication
- Updating Memory Bank to reflect project direction and next steps

## Active Decisions
- Select implementation language/tooling for mapping utilities and validation (TBD)
- Confirm JSON Schema draft (targeting draft-07 for compatibility)
- Define minimal sample dataset scope for validation

## Next Steps
- [ ] Draft unified JSON Schema skeleton (record + API wrapper)
- [ ] Extract mapping tables from docs into actionable tasks/issues
- [ ] Prepare representative sample CVE.org and NVD records locally
- [ ] Outline repository structure for implementation (`src/`, `tests/`, `samples/`)
- [ ] Choose JSON Schema validator and test approach

## Blockers
- Decision on implementation language and validation library
- Availability/curation of representative sample datasets

## Questions
- Primary implementation language preference (Python/TypeScript/other)?
- Are backward mappings (unified → source) required now or later?
- Any performance constraints or batch size expectations?

## Notes
- Reference: `docs/unified_schema_strategy.md` for detailed rules

