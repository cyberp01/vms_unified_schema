#!/usr/bin/env python3
import argparse
import json
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

try:
    from urllib.request import urlopen
    from urllib.error import HTTPError, URLError
except Exception:  # pragma: no cover
    urlopen = None  # type: ignore
    HTTPError = Exception  # type: ignore
    URLError = Exception  # type: ignore

sys.path.append(str(Path(__file__).parent))
from cve_org_to_unified import cve_org_to_unified  # type: ignore
from nvd_to_unified import nvd_cve_to_unified  # type: ignore
from merge_unified import merge_sources  # type: ignore

AWG_BASE = "https://cveawg.mitre.org/api/cve/"
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="


def fetch_awg(cve_id: str, timeout: float = 15.0) -> Optional[dict]:
    url = AWG_BASE + cve_id
    try:
        with urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = resp.read()
            return json.loads(data.decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, ValueError):
        return None


def fetch_nvd(cve_id: str, timeout: float = 15.0) -> Optional[dict]:
    url = NVD_BASE + cve_id
    try:
        with urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = resp.read()
            return json.loads(data.decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, ValueError):
        return None


def default_ids_from_awg_samples(samples_dir: Path, limit: int) -> List[str]:
    ids: List[str] = []
    if samples_dir.exists():
        for p in samples_dir.glob("*.json"):
            name = p.stem
            if name.startswith("CVE-"):
                ids.append(name)
    ids.sort()
    return ids[:limit]


def main():
    parser = argparse.ArgumentParser(description="Fetch both CVE.org and NVD CVEs, map to unified, then merge with normalization/dedup.")
    parser.add_argument("--ids", type=str, default="", help="Comma-separated CVE IDs. If empty, use first 10 from docs/samples/cve_org/awg.")
    parser.add_argument("--count", type=int, default=10, help="Max number of CVEs to process")
    parser.add_argument("--origdir-cve", type=str, default="docs/samples/cve_org/awg", help="Directory to save CVE.org originals (optional; only saved if fetched)")
    parser.add_argument("--origdir-nvd", type=str, default="docs/samples/nvd/api", help="Directory to save NVD originals (optional; only saved if fetched)")
    parser.add_argument("--outdir-merged", type=str, default="docs/samples/unified/merged", help="Directory to save merged unified outputs")
    args = parser.parse_args()

    outdir_m = Path(args.outdir_merged)
    outdir_m.mkdir(parents=True, exist_ok=True)
    od_cve = Path(args.origdir_cve)
    od_nvd = Path(args.origdir_nvd)
    od_cve.mkdir(parents=True, exist_ok=True)
    od_nvd.mkdir(parents=True, exist_ok=True)

    if args.ids.strip():
        ids = [x.strip() for x in args.ids.split(",") if x.strip()]
    else:
        ids = default_ids_from_awg_samples(Path("docs/samples/cve_org/awg"), args.count or 10)
        if not ids:
            print("No default IDs found; please provide --ids", file=sys.stderr)
            sys.exit(2)

    results: List[Dict[str, str]] = []
    for cve_id in ids[: args.count]:
        raw_cve = fetch_awg(cve_id)
        raw_nvd = fetch_nvd(cve_id)

        if not raw_cve and not raw_nvd:
            continue

        # Save originals if present
        if raw_cve:
            with (od_cve / f"{cve_id}.json").open("w", encoding="utf-8") as f:
                json.dump(raw_cve, f, ensure_ascii=False, separators=(",", ":"))
        if raw_nvd:
            with (od_nvd / f"{cve_id}.json").open("w", encoding="utf-8") as f:
                json.dump(raw_nvd, f, ensure_ascii=False, separators=(",", ":"))

        # Map to unified
        uni_cve = cve_org_to_unified(raw_cve) if raw_cve else None
        cve_item = None
        if raw_nvd and isinstance(raw_nvd.get("vulnerabilities"), list) and raw_nvd["vulnerabilities"]:
            first = raw_nvd["vulnerabilities"][0]
            if isinstance(first, dict):
                cve_item = first.get("cve")
        uni_nvd = nvd_cve_to_unified(cve_item) if cve_item else None

        # Merge
        if uni_cve and uni_nvd:
            merged = merge_sources(uni_cve, uni_nvd)
        else:
            merged = uni_cve or uni_nvd
        if not merged:
            continue

        out_path = outdir_m / f"{cve_id}.merged.json"
        with out_path.open("w", encoding="utf-8") as f:
            json.dump(merged, f, ensure_ascii=False, separators=(",", ":"))

        results.append({
            "id": cve_id,
            "cve_org": str(od_cve / f"{cve_id}.json") if raw_cve else None,
            "nvd": str(od_nvd / f"{cve_id}.json") if raw_nvd else None,
            "merged": str(out_path)
        })
        time.sleep(0.1)

    print(json.dumps({"requested": min(args.count, len(ids)), "merged": results}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

