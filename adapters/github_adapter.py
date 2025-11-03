"""Adapter for GitHub Advisory mock data to Unified CVE v2.0."""

from datetime import datetime, timezone
from typing import Dict, List, Optional


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _pick_cve_id(aliases: List[str], fallback: str) -> str:
    for a in aliases or []:
        if isinstance(a, str) and a.upper().startswith("CVE-"):
            return a
    return fallback


def _map_severity(s: Optional[str]) -> str:
    if not s:
        return "UNKNOWN"
    s = s.upper()
    if s == "MODERATE":
        return "MEDIUM"
    if s in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return s
    return "UNKNOWN"


def normalize_to_unified(raw_item: Dict) -> Dict:
    ghsa_id = raw_item.get("ghsa_id")
    aliases = raw_item.get("aliases") or []
    cve_id = _pick_cve_id(aliases, ghsa_id)
    refs_raw = [r for r in (raw_item.get("references") or []) if isinstance(r, str)]
    refs = [{"url": r, "source": "github"} for r in refs_raw]
    severity = _map_severity(raw_item.get("severity"))
    title = f"GitHub Advisory {ghsa_id}"

    return {
        "schema_version": "2.0",
        "cve_id": cve_id,
        "title": title,
        "description": title,
        "source": {
            "primary": "unified-pipeline",
            "derived_from": ["github"],
            "ingestion_date": _now_iso(),
        },
        # No published in mock; set to now to satisfy schema and let merger choose earliest
        "timestamps": {"published": _now_iso()},
        "severity": severity,
        "metrics": {},
        "affected": [],
        "references": refs,
        "enrichment": {"github": {"ghsa_id": ghsa_id, "aliases": aliases}},
        "data_source": {"id": ghsa_id or "github", "type": "api"},
        "raw_data": raw_item,
    }


if __name__ == "__main__":
    from data_sources.mock_github import fetch_mock_data
    import json

    print(json.dumps([normalize_to_unified(x) for x in fetch_mock_data()], indent=2))
