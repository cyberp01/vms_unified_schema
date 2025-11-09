# System Patterns

## Architecture Overview
Stateless transformation pipeline:
- Inputs: CVE.org records (record format), NVD API responses
- Processing: Parse → Map to unified schema → Normalize → Deduplicate → Validate
- Outputs: Unified CVE records (record format) and optionally API-style wrapper

## Design Patterns
- Adapter/Mapper: Source-specific mappers into unified model
- Normalizer: Standardize timestamps, language codes, tags, CPE/CVSS formats
- Deduplicator: Merge by URL, language, CVSS vector, CWE ID, product keys
- Schema Validation: JSON Schema draft-07 validation for unified output

## Component Relationships
- Parsers feed Mappers
- Mappers produce unified draft objects → Normalizer/Deduplicator refine
- Validator checks final objects against unified schema
 - Fetchers pull source samples (AWG/NVD) → Originals saved → Mapped via mapper → Outputs saved for review

## Key Technical Decisions
- Flatten CNA container to root; keep ADP as `additionalSources`
- Separate affected products vs. CPE applicability configurations
- Unify CVSS metrics into a single array with `version`, `source`, `type`
- Track tags with explicit `source`
- Preserve NVD- and CVE-specific fields in grouped objects (`evaluation`, `cisa`, `remediation`)
 - Represent CPE applicability as a node/match graph with `operator`, `negate`, `matches[]`, `children[]`
 - Extend affected products with optional fields: `collectionURL`, `cpes`, `modules`, `platforms`, `repo`, `packageURL`
 - Add `additionalSources.provider` metadata (orgId, shortName, dateUpdated)
 - Constrain `credits.type` to an enum aligned with CVE roles
 - Accept RFC4122-like UUIDs (not only v4)
 - Policy: `state=PUBLISHED` requires at least one reference
 - Map CVE.org metrics with `source: cve.org` and `type: Primary`
 - Persist fetched samples locally under docs/samples for deterministic reviews

## Data Flow
`Source JSON` → `Source Mapper` → `Normalization/Deduplication` → `Unified JSON` → `Validation` → `Persist/Use`

## Integration Points
- Local schemas: `cve_org/cve_schema.json`, `nvd/cve_schema.json`, `nvd/cvss-*.json`
- Future: Optional API wrapper for pagination (no external calls required)

## Security Considerations
- Treat inputs as untrusted; validate strictly against schema
- Avoid executing or fetching remote content from references
- Respect upstream licenses and attribute where required

## Scalability Patterns
- Stateless, embarrassingly parallel transformations over CVE records
- Batch processing for large datasets

## Notes
- Detailed mapping and normalization rules: `docs/unified_schema_strategy.md`
