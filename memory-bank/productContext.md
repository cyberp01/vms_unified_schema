# Product Context

## Problem Statement
Organizations consume CVE data from multiple sources (CVE.org, NVD) with different schemas and conventions. This creates complexity for data ingestion, normalization, and downstream analytics. A unified schema and mapping strategy reduces integration overhead and improves data quality and consistency.

## Target Users
- Security operations and vulnerability management teams
- Data engineering teams integrating CVE data into platforms
- Researchers needing consistent, well-structured CVE records

## User Needs
- A single, well-defined CVE schema compatible with both CVE.org and NVD
- Backward-compatible mapping utilities with documented rules
- Normalized and deduplicated records for reliable analytics
- Validation against JSON Schema with sample data and examples

## User Experience Goals
- Clear, predictable schema with strict validation
- Deterministic transformations and deduplication behavior
- Comprehensive documentation and practical examples

## Key Features
- Unified JSON Schema (record + API wrapper modes)
- Mapping utilities/rules from CVE.org v5.2.0 and NVD v2.2.3
- Normalization/deduplication for descriptions, references, metrics, weaknesses, products, tags
- Validation and example datasets

## User Workflows
- Ingest CVE.org or NVD JSON → Apply mapping/normalization → Validate against unified schema → Store/serve unified records.

## Review Workflow (Samples)
- Fetch CVE.org samples via AWG → Save originals → Map using mapper tool → Save unified outputs → Human review and schema validation.

## Success Metrics
- Coverage: % of upstream fields mappable into unified schema
- Validation: % of sample records passing schema validation
- Integration: Time-to-integrate reduced vs. direct dual-source handling
