# Project Brief

## Overview
Design a unified CVE schema that normalizes and merges data from CVE.org (record submission format v5.2.0) and NVD (API response format v2.2.3). Provide a JSON Schema definition for the unified format, clear mapping rules from both sources, deduplication/normalization logic, and documentation plus examples.

## Core Requirements
- Define a unified JSON Schema supporting both core CVE record and API response wrapper (pagination) use cases.
- Implement one-way mappings from CVE.org and NVD inputs into the unified schema (backward-compatibility in mapping).
- Normalize fields: IDs, timestamps, descriptions, references, metrics (CVSS v2/v3/v4), weaknesses (CWE), affected products, configurations (CPE), tags, and source-specific fields.
- Apply deduplication strategies across descriptions, references, metrics, weaknesses, products, and tags.
- Provide migration examples and documentation of mapping rules.
- Create a validation approach (using JSON Schema) and plan for sample datasets.

## Project Scope
- In scope: Unified schema definition, mapping rules and utilities, normalization/deduplication strategies, validation plan, documentation, and examples.
- Out of scope: Production ingestion pipelines, persistence/storage layers, user interfaces, or live synchronization with upstream APIs.

## Success Criteria
- 100% field coverage for both source schemas into the unified schema (with documented exceptions if any).
- All curated sample records validate against the unified JSON Schema.
- Deterministic mapping results with documented deduplication behavior.
- Clear documentation with runnable examples that demonstrate mapping outcomes.

## Current Deliverables (to date)
- Unified JSON Schema at `schemas/unified.schema.json` (record + API wrapper)
- CVE.org → unified mapper CLI at `tools/cve_org_to_unified.py`
- AWG fetch+map utility at `tools/fetch_and_map_cve_org.py`
- Minimal and fetched samples under `docs/samples/`
 - NVD → unified mapper CLI at `tools/nvd_to_unified.py`
 - NVD fetch+map utility at `tools/fetch_and_map_nvd.py`
 - NVD samples under `docs/samples/nvd/api/` (originals) and `docs/samples/unified/nvd/` (mapped)

## Constraints
- Operate with local schema files (network restricted environment); source schemas available under `cve_org/` and `nvd/`.
- Align to JSON Schema draft-07 (as per CVE.org schema).
- Respect upstream licenses (e.g., CVSS JSON specs) and attribution.

## Stakeholders
- Project owner / product: Drives requirements and prioritization.
- Security data engineering: Implements schema, mappings, validation.
- Downstream consumers: Vulnerability management and data platform teams.

## Notes
- Reference docs: `docs/cve_org_schema_analysis.md`, `docs/nvd_schema_analysis.md`, `docs/unified_schema_strategy.md`.
- Unified schema path: `schemas/unified.schema.json`; minimal samples at `docs/samples/unified/`.
