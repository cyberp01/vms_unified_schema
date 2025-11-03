You are an expert AI architect for cybersecurity data pipelines.
I want you to create a small Python project that demonstrates multi-source CVE data ingestion and normalization into a Unified CVE Schema (v2.0), and validate it using a JSON schema.

Please build a full working repo with the following requirements:

1️⃣ Data Mockers
Create four mock data sources that each return a list of CVE-like JSONs:
	•	CVE.org: has fields cve_id, summary, published_date.
	•	NVD: has fields id, descriptions, metrics.cvssV3.baseScore.
	•	CISA: has fields cve_id, known_exploited, date_added.
	•	GitHub: has fields ghsa_id, aliases, references, severity.

Save these mockers under data_sources/ and name them mock_cveorg.py, mock_nvd.py, etc.
Each file should have a function fetch_mock_data() returning a list of dicts.

2️⃣ Adapters
Create adapter files under adapters/ to normalize each mock source to a UnifiedCVE object.
Each adapter should export a function normalize_to_unified(raw_item: dict) -> dict.
The output should follow the Unified CVE Schema v2.0:

{
  "schema_version": "2.0",
  "cve_id": "...",
  "title": "...",
  "description": "...",
  "source": {...},
  "timestamps": {...},
  "severity": "...",
  "metrics": {...},
  "affected": [],
  "references": [],
  "enrichment": {},
  "data_source": {...}
}

Each adapter should fill as many relevant fields as possible based on its mock input.

3️⃣ Merger
Create core/merger.py that merges multiple UnifiedCVE JSONs with the same cve_id.
Merge rules:
	•	Keep the earliest published timestamp.
	•	Merge all references (unique URLs).
	•	If multiple severity values exist, choose the highest (CRITICAL > HIGH > MEDIUM > LOW).
	•	Merge source.derived_from lists.

4️⃣ Validator
In core/validator.py, write a function validate_unified_cve(obj: dict)
that uses the file schema/unified_cve_v2_schema.json for validation with the jsonschema library.

5️⃣ Pipeline
In core/pipeline.py, create a function run_pipeline() that:
	•	Calls all fetch_mock_data() functions.
	•	Feeds data to their respective adapters.
	•	Merges them by cve_id.
	•	Validates final merged objects.
	•	Prints ✅ or ❌ for each CVE.

6️⃣ main.py
Import run_pipeline() and execute the entire process end-to-end.

7️⃣ Notes
	•	Use only Python standard libraries + jsonschema.
	•	Each file must be runnable independently for testing.
	•	Use clean print outputs for readability.

Finally, generate all Python files and show the repo tree.
