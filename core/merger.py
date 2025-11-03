"""Merger for Unified CVE objects.

Rules:
- Keep earliest published timestamp (date-time, UTC Z).
- Merge all references (unique by URL).
- Severity: choose highest (CRITICAL > HIGH > MEDIUM > LOW > UNKNOWN).
- Merge source.derived_from lists and keep earliest ingestion_date.
- Metrics: keep highest CVSS v3 base_score if present.
"""

from typing import Dict, List, Any, Optional
from datetime import datetime, timezone


_SEV_ORDER = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _parse_dt(s: Optional[str]) -> Optional[datetime]:
    if not s:
        return None
    try:
        # Support Z suffix by replacing with +00:00
        s2 = s.replace("Z", "+00:00")
        return datetime.fromisoformat(s2)
    except Exception:
        return None


def _iso_z(dt: Optional[datetime]) -> Optional[str]:
    if not dt:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _earliest(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if not a:
        return b
    if not b:
        return a
    da = _parse_dt(a)
    db = _parse_dt(b)
    if da and db:
        return _iso_z(da if da <= db else db)
    # Fallback: lexical compare
    return a if a <= b else b


def _max_severity(a: Optional[str], b: Optional[str]) -> str:
    a = (a or "NONE").upper()
    b = (b or "NONE").upper()
    return a if _SEV_ORDER.get(a, 0) >= _SEV_ORDER.get(b, 0) else b


def _ensure_source(obj: Dict[str, Any]) -> None:
    src = obj.setdefault("source", {})
    src.setdefault("primary", "unified-pipeline")
    src.setdefault("derived_from", [])
    # If missing ingestion_date, set now to meet schema
    if not src.get("ingestion_date"):
        src["ingestion_date"] = _iso_z(datetime.now(timezone.utc))


def _merge_references(refs_a: Optional[List[Any]], refs_b: Optional[List[Any]]) -> List[Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for arr in (refs_a or []), (refs_b or []):
        for r in arr:
            if isinstance(r, str):
                r = {"url": r}
            if not isinstance(r, dict):
                continue
            url = r.get("url")
            if not url:
                continue
            out[url] = r if url not in out else {**out[url], **r}
    # Return stable list sorted by URL
    return [out[k] for k in sorted(out.keys())]


def _merge_metrics(m_base: Dict[str, Any], m_new: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(m_base or {})
    # CVSS v3 base score: keep higher
    bs_base = (((out.get("cvss") or {}).get("v3") or {}).get("base_score"))
    bs_new = (((m_new.get("cvss") or {}).get("v3") or {}).get("base_score"))
    if bs_new is not None and (bs_base is None or float(bs_new) > float(bs_base)):
        out.setdefault("cvss", {}).setdefault("v3", {})["base_score"] = bs_new
    # Shallow merge of other keys if absent
    for k, v in (m_new or {}).items():
        if k not in out:
            out[k] = v
    return out


def merge_group(items: List[Dict]) -> Dict:
    base = {}
    for it in items:
        if not base:
            base = {k: v for k, v in it.items()}
            # Ensure expected containers exist
            base.setdefault("references", [])
            _ensure_source(base)
            base.setdefault("timestamps", {})
            base.setdefault("metrics", {})
            base.setdefault("enrichment", {})
            continue

        # Earliest published
        pub_a = (base.get("timestamps") or {}).get("published")
        pub_b = (it.get("timestamps") or {}).get("published")
        earliest = _earliest(pub_a, pub_b)
        if earliest:
            base.setdefault("timestamps", {})["published"] = earliest

        # References unique
        base["references"] = _merge_references(base.get("references"), it.get("references"))

        # Severity max
        base["severity"] = _max_severity(base.get("severity"), it.get("severity"))

        # Merge derived_from
        _ensure_source(base)
        derived = set((base.get("source") or {}).get("derived_from") or [])
        derived.update(((it.get("source") or {}).get("derived_from") or []))
        base.setdefault("source", {}).setdefault("derived_from", [])
        base["source"]["derived_from"] = sorted(derived)
        # Keep earliest ingestion_date
        ing_a = (base.get("source") or {}).get("ingestion_date")
        ing_b = (it.get("source") or {}).get("ingestion_date")
        earliest_ing = _earliest(ing_a, ing_b)
        if earliest_ing:
            base["source"]["ingestion_date"] = earliest_ing

        # Merge metrics (shallow update; keep higher cvss if present)
        base["metrics"] = _merge_metrics(base.get("metrics") or {}, it.get("metrics") or {})

        # Merge enrichment shallow
        enr = base.get("enrichment") or {}
        for k, v in (it.get("enrichment") or {}).items():
            if k not in enr:
                enr[k] = v
        base["enrichment"] = enr

    return base


def merge_by_cve_id(items: List[Dict]) -> List[Dict]:
    buckets: Dict[str, List[Dict]] = {}
    for it in items:
        cid = it.get("cve_id")
        if not cid:
            continue
        buckets.setdefault(cid, []).append(it)
    merged = [merge_group(v) for v in buckets.values()]
    # Ensure source primary and references order stable
    for m in merged:
        _ensure_source(m)
        # references already normalized + sorted by URL
        # Apply top-level defaults to meet schema presence expectations
        if "schema_version" not in m:
            m["schema_version"] = "2.0"
        if "compatible_with" not in m:
            m["compatible_with"] = ["CVEProject 5.x", "NVD 1.x"]
        if "state" not in m:
            m["state"] = "PUBLISHED"
        m.setdefault("metrics", {})
        m.setdefault("cwe", {})
        m.setdefault("affected", [])
        m.setdefault("references", [])
        m.setdefault("exploit", {})
        m.setdefault("enrichment", {})
        m.setdefault("data_source", {})
        m.setdefault("raw_data", {})
    return merged


if __name__ == "__main__":
    # Simple self-test
    a = {
        "schema_version": "2.0",
        "cve_id": "CVE-1",
        "timestamps": {"published": "2023-01-02T00:00:00Z"},
        "severity": "LOW",
        "references": [{"url": "https://u1"}],
        "source": {"primary": "unified-pipeline", "derived_from": ["a"], "ingestion_date": "2023-01-03T00:00:00Z"},
        "metrics": {},
        "affected": [],
        "enrichment": {},
        "data_source": {},
    }
    b = {
        "schema_version": "2.0",
        "cve_id": "CVE-1",
        "timestamps": {"published": "2023-01-01T12:00:00Z"},
        "severity": "HIGH",
        "references": [{"url": "https://u2"}, {"url": "https://u1"}],
        "source": {"primary": "unified-pipeline", "derived_from": ["b"], "ingestion_date": "2023-01-02T00:00:00Z"},
        "metrics": {"cvss": {"v3": {"base_score": 8.2}}},
        "affected": [],
        "enrichment": {},
        "data_source": {},
    }
    import json

    print(json.dumps(merge_by_cve_id([a, b]), indent=2))
