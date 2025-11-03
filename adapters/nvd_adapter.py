"""Adapter for NVD mock data to Unified CVE v2.0."""

from datetime import datetime, timezone
from typing import Dict, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _severity_from_cvss(base_score: Optional[float]) -> str:
    if base_score is None:
        return "UNKNOWN"
    if base_score >= 9.0:
        return "CRITICAL"
    if base_score >= 7.0:
        return "HIGH"
    if base_score >= 4.0:
        return "MEDIUM"
    if base_score > 0:
        return "LOW"
    return "UNKNOWN"


def normalize_to_unified(raw_item: Dict) -> Dict:
    cve_id = raw_item.get("id")
    descriptions = raw_item.get("descriptions") or []
    title = None
    for d in descriptions:
        if isinstance(d, dict) and d.get("lang") == "en":
            title = d.get("value")
            break
    base_score = None
    try:
        base_score = float(raw_item.get("metrics", {}).get("cvssV3", {}).get("baseScore"))
    except Exception:
        base_score = None

    metrics = {}
    if base_score is not None:
        metrics = {"cvss": {"v3": {"base_score": base_score}}}

    return {
        "schema_version": "2.0",
        "cve_id": cve_id,
        "title": title or cve_id,
        "description": title or cve_id,
        "source": {
            "primary": "unified-pipeline",
            "derived_from": ["nvd"],
            "ingestion_date": _now_iso(),
        },
        # NVD mock lacks published; pipeline will merge from other sources
        "timestamps": {"published": _now_iso()},
        "severity": _severity_from_cvss(base_score),
        "metrics": metrics,
        "affected": [],
        "references": [],
        "enrichment": {},
        "data_source": {"id": cve_id or "nvd", "type": "api"},
        "raw_data": raw_item,
    }


if __name__ == "__main__":
    from data_sources.mock_nvd import fetch_mock_data
    import json

    print(json.dumps([normalize_to_unified(x) for x in fetch_mock_data()], indent=2))
