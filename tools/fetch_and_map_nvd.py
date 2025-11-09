#!/usr/bin/env python3
import argparse
import json
import sys
import time
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

try:
    from urllib.request import urlopen
    from urllib.error import HTTPError, URLError
except Exception:  # pragma: no cover
    urlopen = None  # type: ignore
    HTTPError = Exception  # type: ignore
    URLError = Exception  # type: ignore

sys.path.append(str(Path(__file__).parent))
from nvd_to_unified import nvd_cve_to_unified  # type: ignore


NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="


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


def default_ids_from_awg_samples(samples_dir: Path) -> List[str]:
    ids: List[str] = []
    if not samples_dir.exists():
        return ids
    for p in samples_dir.glob("*.json"):
        name = p.stem
        if name.startswith("CVE-"):
            ids.append(name)
    # Keep deterministic order
    ids.sort()
    return ids[:10]


def main():
    parser = argparse.ArgumentParser(description="Fetch CVEs from NVD and map to unified schema.")
    parser.add_argument("--ids", type=str, default="", help="Comma-separated CVE IDs. If empty, use first 10 from docs/samples/cve_org/awg.")
    parser.add_argument("--outdir", type=str, default="docs/samples/unified/nvd", help="Output directory for unified JSON")
    parser.add_argument("--origdir", type=str, default="docs/samples/nvd/api", help="Output directory for NVD API originals")
    parser.add_argument("--count", type=int, default=10, help="Maximum number of CVEs to fetch (default 10)")
    args = parser.parse_args()

    outdir = Path(args.outdir)
    origdir = Path(args.origdir)
    outdir.mkdir(parents=True, exist_ok=True)
    origdir.mkdir(parents=True, exist_ok=True)

    ids: List[str] = []
    if args.ids.strip():
        ids = [i.strip() for i in args.ids.split(",") if i.strip()]
    else:
        ids = default_ids_from_awg_samples(Path("docs/samples/cve_org/awg"))
        if not ids:
            print("No default IDs found. Please provide --ids.", file=sys.stderr)
            sys.exit(2)

    fetched: List[Tuple[str, Path, Path]] = []
    for cve_id in ids[: args.count]:
        resp = fetch_nvd(cve_id)
        if not resp or not isinstance(resp, dict) or not resp.get("vulnerabilities"):
            continue
        vulns = resp.get("vulnerabilities")
        if not isinstance(vulns, list) or not vulns:
            continue
        # Save original response
        orig_path = origdir / f"{cve_id}.json"
        with orig_path.open("w", encoding="utf-8") as f:
            json.dump(resp, f, ensure_ascii=False, separators=(",", ":"))

        # Map first cve item in response (should be the requested one)
        cve_item = vulns[0].get("cve") if isinstance(vulns[0], dict) else None
        if not isinstance(cve_item, dict):
            continue
        unified = nvd_cve_to_unified(cve_item)

        out_path = outdir / f"{cve_id}.unified.json"
        with out_path.open("w", encoding="utf-8") as f:
            json.dump(unified, f, ensure_ascii=False, separators=(",", ":"))

        fetched.append((cve_id, orig_path, out_path))
        time.sleep(0.1)

    print(json.dumps(
        {
            "requested": min(args.count, len(ids)),
            "fetched": [
                {"id": cid, "original": str(op), "unified": str(up)} for (cid, op, up) in fetched
            ],
        },
        ensure_ascii=False,
        indent=2,
    ))


if __name__ == "__main__":
    main()

