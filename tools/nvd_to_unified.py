#!/usr/bin/env python3
import argparse
import json
from typing import Any, Dict, List, Optional


def _get(d: Dict[str, Any], path: List[str], default=None):
    cur: Any = d
    for p in path:
        if not isinstance(cur, dict) or p not in cur:
            return default
        cur = cur[p]
    return cur


def map_descriptions(descs: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(descs, list):
        return out
    for d in descs:
        if not isinstance(d, dict):
            continue
        lang = d.get("lang")
        val = d.get("value")
        if lang and val:
            out.append({"lang": lang, "value": val})
    return out


def map_references(refs: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(refs, list):
        return out
    for r in refs:
        if not isinstance(r, dict):
            continue
        url = r.get("url")
        if not url:
            continue
        item: Dict[str, Any] = {"url": url}
        if r.get("source") is not None:
            item["source"] = r.get("source")
        if isinstance(r.get("tags"), list):
            item["tags"] = r.get("tags")
        out.append(item)
    return out


def _metric_items_from_array(arr: Optional[List[Dict[str, Any]]], version: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(arr, list):
        return out
    for m in arr:
        if not isinstance(m, dict):
            continue
        src = m.get("source") or "nvd"
        mtype = m.get("type") or "Primary"
        cvss = m.get("cvssData", {}) or {}
        vector = cvss.get("vectorString")
        item: Dict[str, Any] = {
            "version": version,
            "vectorString": vector,
            "source": src,
            "type": mtype,
            "scenarios": [],
        }
        # Optional common scores
        for k_src, k_dst in [("baseScore", "baseScore")]:
            if k_src in cvss:
                item[k_dst] = cvss.get(k_src)
        # v3/v2 expose exploitabilityScore/impactScore at metric level
        for k in ["exploitabilityScore", "impactScore"]:
            if k in m:
                item[k] = m.get(k)
        # Only include if we have a vector and version
        if item.get("vectorString"):
            out.append(item)
    return out


def map_metrics_nvd(metrics: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(metrics, dict):
        return out
    out.extend(_metric_items_from_array(metrics.get("cvssMetricV40"), "4.0"))
    out.extend(_metric_items_from_array(metrics.get("cvssMetricV31"), "3.1"))
    out.extend(_metric_items_from_array(metrics.get("cvssMetricV30"), "3.0"))
    out.extend(_metric_items_from_array(metrics.get("cvssMetricV2"), "2.0"))
    return out


def map_weaknesses_nvd(weaks: Any) -> List[Dict[str, Any]]:
    if not isinstance(weaks, list):
        return []
    by_cwe: Dict[str, Dict[str, Any]] = {}
    for w in weaks:
        if not isinstance(w, dict):
            continue
        src = w.get("source") or "nvd"
        descs = w.get("description")
        if not isinstance(descs, list):
            continue
        for d in descs:
            if not isinstance(d, dict):
                continue
            val = d.get("value")
            if not isinstance(val, str):
                continue
            # NVD often puts CWE-ID in description.value (e.g., "CWE-79")
            cwe = val.strip()
            if not cwe.startswith("CWE-"):
                continue
            entry = by_cwe.setdefault(cwe, {"cweId": cwe, "descriptions": [], "source": src})
            lang = d.get("lang")
            if lang and val:
                entry["descriptions"].append({"lang": lang, "value": val})
    return list(by_cwe.values())


def map_configurations_nvd(configs: Any) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(configs, list):
        return out
    for cfg in configs:
        if not isinstance(cfg, dict):
            continue
        nodes = cfg.get("nodes")
        mapped_nodes: List[Dict[str, Any]] = []
        if isinstance(nodes, list):
            for node in nodes:
                if not isinstance(node, dict):
                    continue
                mapped_node: Dict[str, Any] = {}
                if node.get("operator"):
                    mapped_node["operator"] = node.get("operator")
                if node.get("negate") is not None:
                    mapped_node["negate"] = node.get("negate")
                # cpeMatch
                matches: List[Dict[str, Any]] = []
                for m in node.get("cpeMatch", []) or []:
                    if not isinstance(m, dict):
                        continue
                    match: Dict[str, Any] = {}
                    if m.get("criteria"):
                        match["cpe23Uri"] = m.get("criteria")
                    if m.get("vulnerable") is not None:
                        match["vulnerable"] = m.get("vulnerable")
                    if m.get("matchCriteriaId"):
                        match["matchCriteriaId"] = m.get("matchCriteriaId")
                    for k in [
                        "versionStartIncluding",
                        "versionStartExcluding",
                        "versionEndIncluding",
                        "versionEndExcluding",
                    ]:
                        if m.get(k) is not None:
                            match[k] = m.get(k)
                    if match:
                        matches.append(match)
                if matches:
                    mapped_node["matches"] = matches
                # children
                children = node.get("children")
                if isinstance(children, list) and children:
                    # Shallow map of children (recursive enough for common cases)
                    child_nodes: List[Dict[str, Any]] = []
                    for ch in children:
                        if not isinstance(ch, dict):
                            continue
                        child_nodes.append({k: ch.get(k) for k in ch.keys() if k in ("operator", "negate")})
                    if child_nodes:
                        mapped_node["children"] = child_nodes
                if mapped_node:
                    mapped_nodes.append(mapped_node)
        if mapped_nodes:
            out.append({"nodes": mapped_nodes})
    return out


def nvd_cve_to_unified(cve_item: Dict[str, Any]) -> Dict[str, Any]:
    unified: Dict[str, Any] = {}
    # id/state
    cve_id = cve_item.get("id")
    unified["id"] = cve_id
    status = cve_item.get("vulnStatus") or "PUBLISHED"
    if isinstance(status, str) and status.lower() == "rejected":
        unified["state"] = "REJECTED"
    else:
        unified["state"] = "PUBLISHED"

    # source
    source: Dict[str, Any] = {}
    if cve_item.get("sourceIdentifier"):
        source["identifier"] = cve_item.get("sourceIdentifier")
    else:
        source["identifier"] = "nvd"
    unified["source"] = source

    # dates
    dates: Dict[str, Any] = {}
    if cve_item.get("published"):
        dates["published"] = cve_item.get("published")
    if cve_item.get("lastModified"):
        dates["lastModified"] = cve_item.get("lastModified")
    if dates:
        unified["dates"] = dates

    # descriptions
    unified["descriptions"] = map_descriptions(cve_item.get("descriptions"))

    # references
    refs = map_references(cve_item.get("references"))
    if refs:
        unified["references"] = refs

    # metrics
    metrics = map_metrics_nvd(cve_item.get("metrics"))
    if metrics:
        unified["metrics"] = metrics

    # weaknesses
    weaks = map_weaknesses_nvd(cve_item.get("weaknesses"))
    if weaks:
        unified["weaknesses"] = weaks

    # affected → configurations (CPE)
    configs = map_configurations_nvd(cve_item.get("configurations"))
    if configs:
        unified["affected"] = {"configurations": configs}

    # NVD-specific carryovers
    evaluation: Dict[str, Any] = {}
    if cve_item.get("evaluatorComment"):
        evaluation["comment"] = cve_item.get("evaluatorComment")
    if cve_item.get("evaluatorSolution"):
        evaluation["solution"] = cve_item.get("evaluatorSolution")
    if cve_item.get("evaluatorImpact"):
        evaluation["impact"] = cve_item.get("evaluatorImpact")
    if evaluation:
        unified["evaluation"] = evaluation

    cisa: Dict[str, Any] = {}
    for src, dst in [
        ("cisaExploitAdd", "exploitAdd"),
        ("cisaActionDue", "actionDue"),
        ("cisaRequiredAction", "requiredAction"),
        ("cisaVulnerabilityName", "vulnerabilityName"),
    ]:
        val = cve_item.get(src)
        if val is not None:
            cisa[dst] = val
    if cisa:
        unified["cisa"] = cisa

    # vendorComments
    vcomments = cve_item.get("vendorComments")
    if isinstance(vcomments, list) and vcomments:
        unified["vendorComments"] = []
        for vc in vcomments:
            if not isinstance(vc, dict):
                continue
            if not all(k in vc for k in ("organization", "comment", "lastModified")):
                continue
            unified["vendorComments"].append({
                "organization": vc.get("organization"),
                "comment": vc.get("comment"),
                "lastModified": vc.get("lastModified"),
            })

    # tags (NVD: cveTags with sourceIdentifier + tags)
    cve_tags = cve_item.get("cveTags")
    if isinstance(cve_tags, list) and cve_tags:
        tagsets: List[Dict[str, Any]] = []
        for t in cve_tags:
            if not isinstance(t, dict):
                continue
            if not isinstance(t.get("tags"), list):
                continue
            tagsets.append({
                "source": t.get("sourceIdentifier") or "nvd",
                "tags": t.get("tags") or [],
            })
        if tagsets:
            unified["tags"] = tagsets

    return unified


def main():
    parser = argparse.ArgumentParser(description="Map an NVD API v2 CVE item (cve) to the unified schema JSON.")
    parser.add_argument("input", help="Path to NVD API response JSON (with 'vulnerabilities' array) or a single cve item file")
    parser.add_argument("-o", "--output", help="Output file (defaults to stdout)")
    parser.add_argument("--item-index", type=int, default=0, help="Index in vulnerabilities array (default 0)")
    args = parser.parse_args()

    with open(args.input, "r", encoding="utf-8") as f:
        data = json.load(f)

    # Accept either full API response (with vulnerabilities) or a single cve item
    if isinstance(data, dict) and "vulnerabilities" in data:
        vulns = data.get("vulnerabilities") or []
        if not isinstance(vulns, list) or len(vulns) == 0:
            raise SystemExit("No vulnerabilities in input")
        idx = min(max(args.item_index, 0), len(vulns) - 1)
        cve_item = vulns[idx].get("cve") if isinstance(vulns[idx], dict) else None
    else:
        cve_item = data

    if not isinstance(cve_item, dict) or not cve_item.get("id"):
        raise SystemExit("Input does not contain a valid NVD cve item")

    unified = nvd_cve_to_unified(cve_item)
    output = json.dumps(unified, ensure_ascii=False, separators=(",", ":"))

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output)
    else:
        print(output)


if __name__ == "__main__":
    main()

