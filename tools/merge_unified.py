#!/usr/bin/env python3
import copy
from typing import Any, Dict, List, Optional, Tuple


def _lc(s: Optional[str]) -> Optional[str]:
    return s.lower() if isinstance(s, str) else s


def _uniq(seq):
    seen = set()
    out = []
    for x in seq:
        t = tuple(sorted(x.items())) if isinstance(x, dict) else x
        if t not in seen:
            seen.add(t)
            out.append(x)
    return out


def normalize_lang(lang: Optional[str]) -> Optional[str]:
    if not isinstance(lang, str):
        return lang
    # Minimal BCP47 normalization: lowercase, keep region as-is if present
    return lang.strip()


def normalize_record(r: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(r)
    # Normalize language codes
    if isinstance(out.get("descriptions"), list):
        for d in out["descriptions"]:
            if isinstance(d, dict) and "lang" in d:
                d["lang"] = normalize_lang(d.get("lang"))
    # Normalize reference URLs (trim spaces)
    if isinstance(out.get("references"), list):
        for ref in out["references"]:
            if isinstance(ref, dict) and isinstance(ref.get("url"), str):
                ref["url"] = ref["url"].strip()
    return out


def merge_sources(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """
    Merge two unified records (e.g., CVE.org-mapped 'a' and NVD-mapped 'b').
    Preferences per docs/unified_schema_strategy.md.
    """
    a = normalize_record(a)
    b = normalize_record(b)

    def pick(*vals):
        for v in vals:
            if v is not None:
                return v
        return None

    out: Dict[str, Any] = {}
    # id/state
    out["id"] = pick(a.get("id"), b.get("id"))
    # State preference: if any is REJECTED → REJECTED; else prefer a, then b
    state_a = a.get("state")
    state_b = b.get("state")
    if state_a == "REJECTED" or state_b == "REJECTED":
        out["state"] = "REJECTED"
    else:
        out["state"] = pick(state_a, state_b, "PUBLISHED")

    # dataVersion: keep a if present, else b
    if a.get("dataVersion") or b.get("dataVersion"):
        out["dataVersion"] = pick(a.get("dataVersion"), b.get("dataVersion"))

    # source: merge fields
    src: Dict[str, Any] = {}
    for k in ["assignerOrgId", "identifier", "discovery"]:
        val = pick(a.get("source", {}).get(k), b.get("source", {}).get(k))
        if val is not None:
            src[k] = val
    # provider from a preferred
    prov = pick(a.get("source", {}).get("provider"), b.get("source", {}).get("provider"))
    if prov is not None:
        src["provider"] = prov
    if src:
        out["source"] = src

    # dates: merge keys; prefer a
    dates: Dict[str, Any] = {}
    for k in ["published", "lastModified", "reserved", "assigned", "public", "rejected"]:
        v = pick(a.get("dates", {}).get(k), b.get("dates", {}).get(k))
        if v is not None:
            dates[k] = v
    if dates:
        out["dates"] = dates

    # descriptions: merge by lang, prefer a.value, merge supportingMedia
    desc_map: Dict[str, Dict[str, Any]] = {}
    for src_list, src_name in [(b.get("descriptions"), "b"), (a.get("descriptions"), "a")]:
        if not isinstance(src_list, list):
            continue
        for d in src_list:
            if not isinstance(d, dict):
                continue
            lang = d.get("lang")
            val = d.get("value")
            if not lang or not val:
                continue
            key = lang
            exist = desc_map.get(key)
            if exist is None or src_name == "a":
                # prefer a over b
                desc_map[key] = {
                    "lang": lang,
                    "value": val,
                    "supportingMedia": (d.get("supportingMedia") or [])[:],
                }
            else:
                # merge supporting media
                sm = exist.get("supportingMedia") or []
                sm2 = d.get("supportingMedia") or []
                exist["supportingMedia"] = _uniq(sm + sm2)
    if desc_map:
        out["descriptions"] = list(desc_map.values())

    # references: dedup by URL (lowercase)
    ref_map: Dict[str, Dict[str, Any]] = {}
    for src_list, prefer_name in [
        (b.get("references"), False),
        (a.get("references"), True),
    ]:
        if not isinstance(src_list, list):
            continue
        for r in src_list:
            if not isinstance(r, dict):
                continue
            url = r.get("url")
            if not isinstance(url, str) or not url:
                continue
            k = _lc(url)
            cur = ref_map.get(k)
            if cur is None:
                ref_map[k] = {
                    "url": url,
                    "name": r.get("name"),
                    "tags": list(r.get("tags") or []),
                    "source": r.get("source"),
                }
            else:
                # merge tags
                tags = (cur.get("tags") or []) + (r.get("tags") or [])
                cur["tags"] = sorted(set(tags))
                # prefer name from a (prefer_name=True)
                if prefer_name and r.get("name"):
                    cur["name"] = r.get("name")
                # source: keep any if missing
                if cur.get("source") is None and r.get("source") is not None:
                    cur["source"] = r.get("source")
    if ref_map:
        out["references"] = list(ref_map.values())

    # metrics: merge by (version, vectorString). Prefer NVD (b) as Primary
    def key_metric(m: Dict[str, Any]) -> Optional[Tuple[str, str]]:
        v = m.get("version")
        vec = m.get("vectorString")
        return (v, vec) if isinstance(v, str) and isinstance(vec, str) else None

    met_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    # Add a (CVE.org) first as baseline
    for m in a.get("metrics", []) or []:
        if not isinstance(m, dict):
            continue
        k = key_metric(m)
        if not k:
            continue
        met_map.setdefault(k, m)
    # Merge/override with b (NVD), prefer NVD as Primary
    for m in b.get("metrics", []) or []:
        if not isinstance(m, dict):
            continue
        k = key_metric(m)
        if not k:
            continue
        existing = met_map.get(k)
        if existing is None:
            met_map[k] = m
        else:
            # prefer NVD metric overall and mark it Primary
            merged = dict(existing)
            merged.update(m)
            merged["type"] = m.get("type") or "Primary"
            met_map[k] = merged
    if met_map:
        # Re-mark any remaining CVE.org-only metrics as Secondary if NVD has any metrics of same version
        any_nvd = any((isinstance(x, dict) and (x.get("source") or "").lower().startswith("nvd")) for x in met_map.values())
        metrics_out: List[Dict[str, Any]] = []
        for k, mm in met_map.items():
            mm2 = dict(mm)
            if any_nvd and (mm2.get("source") == "cve.org"):
                mm2["type"] = "Secondary"
            mm2.setdefault("scenarios", [])
            metrics_out.append(mm2)
        out["metrics"] = metrics_out

    # weaknesses: merge by cweId
    weak_map: Dict[str, Dict[str, Any]] = {}
    for src_list in [a.get("weaknesses"), b.get("weaknesses")]:
        if not isinstance(src_list, list):
            continue
        for w in src_list:
            if not isinstance(w, dict):
                continue
            cwe = w.get("cweId")
            if not isinstance(cwe, str):
                continue
            cur = weak_map.get(cwe)
            if cur is None:
                weak_map[cwe] = {
                    "cweId": cwe,
                    "descriptions": list(w.get("descriptions") or []),
                    "source": w.get("source"),
                }
            else:
                # merge descriptions
                ds = (cur.get("descriptions") or []) + (w.get("descriptions") or [])
                cur["descriptions"] = _uniq(ds)
                # keep source if missing
                if cur.get("source") is None and w.get("source") is not None:
                    cur["source"] = w.get("source")
    if weak_map:
        out["weaknesses"] = list(weak_map.values())

    # affected: prefer products from a; configurations from b; merge if both
    affected: Dict[str, Any] = {}
    prods = (a.get("affected", {}) or {}).get("products")
    if isinstance(prods, list) and prods:
        # Dedup by (vendor, product, packageName)
        keyset = set()
        out_prods: List[Dict[str, Any]] = []
        for p in prods:
            if not isinstance(p, dict):
                continue
            key = (p.get("vendor"), p.get("product"), p.get("packageName"))
            if key in keyset:
                # merge versions if any
                for op in out_prods:
                    if (op.get("vendor"), op.get("product"), op.get("packageName")) == key:
                        vs = (op.get("versions") or []) + (p.get("versions") or [])
                        op["versions"] = _uniq(vs)
                        break
            else:
                keyset.add(key)
                out_prods.append(p)
        if out_prods:
            affected["products"] = out_prods
    configs = (b.get("affected", {}) or {}).get("configurations")
    if isinstance(configs, list) and configs:
        affected["configurations"] = configs
    if affected:
        out["affected"] = affected

    # remediation: keep from a if any
    if isinstance(a.get("remediation"), dict) and a.get("remediation"):
        out["remediation"] = a.get("remediation")

    # tags: merge by source with unique tags
    tag_map: Dict[str, List[str]] = {}
    for src_list in [a.get("tags"), b.get("tags")]:
        if not isinstance(src_list, list):
            continue
        for t in src_list:
            if not isinstance(t, dict):
                continue
            s = t.get("source") or ""
            tags = t.get("tags") or []
            acc = tag_map.setdefault(s, [])
            acc.extend([x for x in tags if isinstance(x, str)])
    if tag_map:
        out["tags"] = [{"source": s, "tags": sorted(set(v))} for s, v in tag_map.items()]

    # title, timeline, credits, taxonomyMappings: prefer a; fallback b
    for k in ["title", "timeline", "credits", "taxonomyMappings"]:
        if a.get(k) is not None:
            out[k] = a.get(k)
        elif b.get(k) is not None:
            out[k] = b.get(k)

    # evaluation, cisa, vendorComments: prefer b (NVD)
    for k in ["evaluation", "cisa", "vendorComments"]:
        if b.get(k) is not None:
            out[k] = b.get(k)
        elif a.get(k) is not None:
            out[k] = a.get(k)

    # additionalSources: keep from a (ADP)
    if a.get("additionalSources") is not None:
        out["additionalSources"] = a.get("additionalSources")

    return out

