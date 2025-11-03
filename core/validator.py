"""Validator for Unified CVE v2.0 using jsonschema."""

from __future__ import annotations

import json
import os
from typing import Dict, Tuple

from jsonschema import Draft202012Validator


def _load_schema() -> Dict:
    here = os.path.dirname(os.path.abspath(__file__))
    schema_path = os.path.join(here, "..", "schema", "unified_cve_v2_schema.json")
    with open(os.path.normpath(schema_path), "r", encoding="utf-8") as f:
        return json.load(f)


_SCHEMA = _load_schema()
_VALIDATOR = Draft202012Validator(_SCHEMA)


def validate_unified_cve(obj: Dict) -> Tuple[bool, str | None]:
    """Validate a Unified CVE object.

    Returns (ok, error_message). If ok is False, error_message describes the first error.
    """
    errors = sorted(_VALIDATOR.iter_errors(obj), key=lambda e: e.path)
    if errors:
        e = errors[0]
        path = "/".join([str(p) for p in e.path])
        return False, f"{e.message} at {path or '<root>'}"
    return True, None


if __name__ == "__main__":
    # Minimal valid object example aligned with schema
    example = {
        "schema_version": "2.0",
        "cve_id": "CVE-2025-0001",
        "title": "Example",
        "description": "Example",
        "source": {"primary": "unified-pipeline", "derived_from": ["self"], "ingestion_date": "2025-01-01T00:00:00Z"},
        "timestamps": {"published": "2025-01-01T00:00:00Z"},
        "severity": "LOW",
        "metrics": {},
        "affected": [],
        "references": [{"url": "https://example.com/advisory"}],
        "enrichment": {},
        "data_source": {"id": "self", "type": "api"},
        "raw_data": {},
    }
    ok, err = validate_unified_cve(example)
    print("VALID" if ok else f"INVALID: {err}")
