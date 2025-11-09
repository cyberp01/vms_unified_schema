#!/usr/bin/env python3
import argparse
import json
import sys
from typing import Any, Dict, List


def _get(d: Dict[str, Any], path: List[str], default=None):
    cur = d
    for p in path:
        if not isinstance(cur, dict) or p not in cur:
            return default
        cur = cur[p]
    return cur


def map_metrics_cve_org(metrics: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(metrics, list):
        return out
    for m in metrics:
        if not isinstance(m, dict):
            continue
        # Each item typically contains a single key like 'cvssV3_1', 'cvssV3_0', 'cvssV2_0', 'cvssV4_0'
        for k, v in m.items():
            if not isinstance(v, dict):
                continue
            # Infer version from key if missing
            ver = v.get("version")
            if not ver:
                if "V3_1" in k or k.endswith("3_1"):
                    ver = "3.1"
                elif "V3_0" in k or k.endswith("3_0"):
                    ver = "3.0"
                elif "V2_0" in k or k.endswith("2_0"):
                    ver = "2.0"
                elif "V4_0" in k or k.endswith("4_0"):
                    ver = "4.0"
            vector = v.get("vectorString")
            item = {
                "version": ver,
                "vectorString": vector,
                "source": "cve.org",
                "type": "Primary",
            }
            # Optional scores if present
            for score_key, unified_key in [
                ("baseScore", "baseScore"),
                ("temporalScore", "temporalScore"),
                ("environmentalScore", "environmentalScore"),
            ]:
                if score_key in v:
                    item[unified_key] = v.get(score_key)

            # Scenarios (if provided elsewhere, keep empty here)
            item["scenarios"] = []

            # Only push if version and vectorString exist
            if item.get("version") and item.get("vectorString"):
                out.append(item)
    return out


def map_problem_types(problem_types: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Extract CWE IDs and descriptions; group by normalized CWE ID
    by_cwe: Dict[str, Dict[str, Any]] = {}
    if not isinstance(problem_types, list):
        return []
    for pt in problem_types:
        descs = pt.get("descriptions")
        if not isinstance(descs, list):
            continue
        for d in descs:
            cwe = d.get("cweId")
            if not cwe:
                continue
            # Normalize CWE format: ensure CWE- prefix
            if not cwe.startswith("CWE-"):
                cwe = f"CWE-{cwe}"
            entry = by_cwe.setdefault(cwe, {"cweId": cwe, "descriptions": [], "source": "cve.org"})
            lang = d.get("lang")
            val = d.get("description") or d.get("value") or ""
            if lang and val:
                entry["descriptions"].append({"lang": lang, "value": val})
    return list(by_cwe.values())


def map_versions(versions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(versions, list):
        return out
    for v in versions:
        item: Dict[str, Any] = {}
        for k in [
            "version",
            "lessThan",
            "lessThanOrEqual",
            "greaterThan",
            "greaterThanOrEqual",
            "status",
        ]:
            if k in v:
                item[k] = v[k]
        if item:
            out.append(item)
    return out


def map_affected(affected: List[Dict[str, Any]]) -> Dict[str, Any]:
    products: List[Dict[str, Any]] = []
    if isinstance(affected, list):
        for a in affected:
            prod: Dict[str, Any] = {}
            for k_src, k_dst in [("vendor", "vendor"), ("product", "product"), ("packageName", "packageName")]:
                if k_src in a:
                    prod[k_dst] = a[k_src]
            # Extended optional fields if present in CVE.org (rare):
            for k in ["collectionURL", "cpes", "modules", "platforms", "repo", "packageURL"]:
                if k in a:
                    prod[k] = a[k]
            if "versions" in a:
                prod["versions"] = map_versions(a.get("versions"))
            if prod:
                products.append(prod)
    return {"products": products} if products else {}


def map_references(refs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(refs, list):
        return out
    for r in refs:
        url = r.get("url")
        if not url:
            continue
        out.append({
            "url": url,
            "name": r.get("name"),
            "tags": r.get("tags", []),
            "source": r.get("source"),
        })
    return out


def map_descriptions(descs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(descs, list):
        return out
    for d in descs:
        lang = d.get("lang")
        val = d.get("value")
        if not lang or not val:
            continue
        out.append({"lang": lang, "value": val, "supportingMedia": d.get("supportingMedia", [])})
    return out


def map_credits(credits: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(credits, list):
        return out
    for c in credits:
        lang = c.get("lang")
        val = c.get("value")
        if not lang or not val:
            continue
        entry = {"lang": lang, "value": val}
        if "user" in c:
            entry["user"] = c.get("user")
        if "type" in c:
            entry["type"] = c.get("type")
        out.append(entry)
    return out


def map_timeline(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(events, list):
        return out
    for e in events:
        time = e.get("time")
        lang = e.get("lang")
        val = e.get("value")
        if time and lang and val:
            out.append({"time": time, "lang": lang, "value": val})
    return out


def map_additional_sources(cve: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    adps = _get(cve, ["containers", "adp"], [])
    if isinstance(adps, list):
        for adp in adps:
            src = {
                "source": "adp",
                "type": "ADP",
                "tags": adp.get("tags", []),
                "data": {k: v for k, v in adp.items() if k != "providerMetadata"},
            }
            prov = adp.get("providerMetadata")
            if isinstance(prov, dict):
                src["provider"] = {
                    k: prov.get(k)
                    for k in ["orgId", "shortName", "dateUpdated"]
                    if prov.get(k) is not None
                }
            out.append(src)
    return out


def cve_org_to_unified(cve: Dict[str, Any]) -> Dict[str, Any]:
    unified: Dict[str, Any] = {}

    # Core identification & state
    cve_meta = cve.get("cveMetadata", {})
    unified["id"] = cve_meta.get("cveId")
    unified["state"] = cve_meta.get("state")
    dv = cve.get("dataVersion")
    if dv:
        unified["dataVersion"] = dv

    # Source
    source: Dict[str, Any] = {}
    if cve_meta.get("assignerOrgId"):
        source["assignerOrgId"] = cve_meta.get("assignerOrgId")
    # CNA provider metadata → source.provider
    prov = _get(cve, ["containers", "cna", "providerMetadata"], {})
    if isinstance(prov, dict) and prov:
        provider = {k: prov.get(k) for k in ["orgId", "shortName", "dateUpdated"] if prov.get(k) is not None}
        if provider:
            source["provider"] = provider
    # Discovery (if present)
    discovery = _get(cve, ["containers", "cna", "source"], None)
    if isinstance(discovery, dict):
        source["discovery"] = discovery
    if source:
        unified["source"] = source

    # Dates
    dates: Dict[str, Any] = {}
    for src_key, dst_key in [
        ("datePublished", "published"),
        ("dateUpdated", "lastModified"),
        ("dateReserved", "reserved"),
        ("dateRejected", "rejected"),
    ]:
        val = cve_meta.get(src_key)
        if val:
            dates[dst_key] = val
    # containers.cna dateAssigned/datePublic
    for src_key, dst_key in [
        ("dateAssigned", "assigned"),
        ("datePublic", "public"),
    ]:
        val = _get(cve, ["containers", "cna", src_key], None)
        if val:
            dates[dst_key] = val
    if dates:
        unified["dates"] = dates

    # Descriptions
    unified["descriptions"] = map_descriptions(_get(cve, ["containers", "cna", "descriptions"], []))

    # References
    refs = map_references(_get(cve, ["containers", "cna", "references"], []))
    if refs:
        unified["references"] = refs

    # Metrics (CVSS)
    metrics = map_metrics_cve_org(_get(cve, ["containers", "cna", "metrics"], []))
    if metrics:
        unified["metrics"] = metrics

    # Weaknesses (from problemTypes)
    weaknesses = map_problem_types(_get(cve, ["containers", "cna", "problemTypes"], []))
    if weaknesses:
        unified["weaknesses"] = weaknesses

    # Affected products
    affected = map_affected(_get(cve, ["containers", "cna", "affected"], []))
    if affected:
        unified["affected"] = affected

    # Title, timeline, credits
    title = _get(cve, ["containers", "cna", "title"], None)
    if title:
        unified["title"] = title
    timeline = map_timeline(_get(cve, ["containers", "cna", "timeline"], []))
    if timeline:
        unified["timeline"] = timeline
    credits = map_credits(_get(cve, ["containers", "cna", "credits"], []))
    if credits:
        unified["credits"] = credits

    # Additional sources (ADP)
    add_src = map_additional_sources(cve)
    if add_src:
        unified["additionalSources"] = add_src

    # Tags (containers.cna.tags / containers.adp[].tags)
    tags = []
    cna_tags = _get(cve, ["containers", "cna", "tags"], None)
    if isinstance(cna_tags, list) and cna_tags:
        tags.append({"source": "cna", "tags": cna_tags})
    adps = _get(cve, ["containers", "adp"], [])
    if isinstance(adps, list):
        for adp in adps:
            if isinstance(adp.get("tags"), list) and adp.get("tags"):
                tags.append({"source": "adp", "tags": adp.get("tags")})
    if tags:
        unified["tags"] = tags

    return unified


def main():
    parser = argparse.ArgumentParser(description="Map a CVE.org record to the unified schema JSON.")
    parser.add_argument("input", help="Path to CVE.org JSON file")
    parser.add_argument("-o", "--output", help="Output file (defaults to stdout)")
    args = parser.parse_args()

    with open(args.input, "r", encoding="utf-8") as f:
        cve = json.load(f)

    unified = cve_org_to_unified(cve)

    # Basic presence checks (id, state, descriptions, source)
    missing = []
    for key in ["id", "state", "descriptions", "source"]:
        if key not in unified or (key in ["descriptions"] and not unified[key]):
            missing.append(key)
    if missing:
        print(f"Warning: unified record missing expected keys: {', '.join(missing)}", file=sys.stderr)

    output = json.dumps(unified, ensure_ascii=False, separators=(",", ":"))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
    else:
        print(output)


if __name__ == "__main__":
    main()

