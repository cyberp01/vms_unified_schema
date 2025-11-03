"""Adapter for CVE.org mock data to Unified CVE v2.0."""

from datetime import datetime, timezone
from typing import Dict, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _to_iso_datetime(date_str: Optional[str]) -> Optional[str]:
    if not date_str:
        return None
    # Input is YYYY-MM-DD in mock; normalize to UTC midnight
    if len(date_str) == 10:
        return f"{date_str}T00:00:00Z"
    return date_str


def normalize_to_unified(raw_item: Dict) -> Dict:
    cve_id = raw_item.get("cve_id")
    title = raw_item.get("summary")
    published = _to_iso_datetime(raw_item.get("published_date"))
    return {
        "schema_version": "2.0",
        "cve_id": cve_id,
        "title": title,
        "description": title,
        "source": {
            "primary": "unified-pipeline",
            "derived_from": ["cve.org"],
            "ingestion_date": _now_iso(),
        },
        "timestamps": {"published": published} if published else {"published": _now_iso()},
        "severity": "UNKNOWN",
        "metrics": {},
        "affected": [],
        "references": [],
        "enrichment": {},
        "data_source": {"id": cve_id or "cve.org", "type": "api"},
        "raw_data": raw_item,
    }


if __name__ == "__main__":
    from data_sources.mock_cveorg import fetch_mock_data
    import json

    print(json.dumps([normalize_to_unified(x) for x in fetch_mock_data()], indent=2))
