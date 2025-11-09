#!/usr/bin/env python3
import argparse
import json
import random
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

# Local import of the mapper
sys.path.append(str(Path(__file__).parent))
from cve_org_to_unified import cve_org_to_unified  # type: ignore


AWG_BASE = "https://cveawg.mitre.org/api/cve/"


def gen_candidate_ids(years: Iterable[int], per_year: int = 50) -> List[str]:
    ids: List[str] = []
    # CVE IDs have variable number lengths; we’ll sample mixed sizes
    lengths = [4, 5, 6]
    for y in years:
        for _ in range(per_year):
            ln = random.choice(lengths)
            num = random.randint(0, 10**ln - 1)
            ids.append(f"CVE-{y}-{num:0{ln}d}")
    random.shuffle(ids)
    return ids


def fetch_cve(cve_id: str, timeout: float = 10.0) -> Optional[dict]:
    url = AWG_BASE + cve_id
    try:
        with urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = resp.read()
            return json.loads(data.decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, ValueError):
        return None


def main():
    parser = argparse.ArgumentParser(description="Fetch random CVE.org records from AWG and map to unified.")
    parser.add_argument("--count", type=int, default=10, help="Number of CVEs to fetch (default 10)")
    parser.add_argument("--years", type=str, default="2020-2025", help="Year range e.g. 2020-2025 or comma list")
    parser.add_argument("--outdir", type=str, default="docs/samples/unified/awg", help="Output directory for unified JSON")
    parser.add_argument("--origdir", type=str, default="docs/samples/cve_org/awg", help="Output directory for originals")
    parser.add_argument("--max-attempts", type=int, default=400, help="Maximum candidate attempts to reach target count")
    args = parser.parse_args()

    # Parse years
    years: List[int] = []
    if "-" in args.years:
        a, b = args.years.split("-", 1)
        years = list(range(int(a), int(b) + 1))
    else:
        years = [int(x) for x in args.years.split(",") if x.strip()]

    outdir = Path(args.outdir)
    origdir = Path(args.origdir)
    outdir.mkdir(parents=True, exist_ok=True)
    origdir.mkdir(parents=True, exist_ok=True)

    candidates = gen_candidate_ids(years, per_year=max(20, args.count * 10))

    fetched: List[Tuple[str, Path, Path]] = []
    attempts = 0
    for cve_id in candidates:
        if len(fetched) >= args.count or attempts >= args.max_attempts:
            break
        attempts += 1
        rec = fetch_cve(cve_id)
        if not rec:
            continue
        # Expect CVE.org layout with cveMetadata
        if not isinstance(rec, dict) or "cveMetadata" not in rec:
            continue

        # Save original
        orig_path = origdir / f"{cve_id}.json"
        with orig_path.open("w", encoding="utf-8") as f:
            json.dump(rec, f, ensure_ascii=False, separators=(",", ":"))

        # Map to unified and save
        unified = cve_org_to_unified(rec)
        out_path = outdir / f"{cve_id}.unified.json"
        with out_path.open("w", encoding="utf-8") as f:
            json.dump(unified, f, ensure_ascii=False, separators=(",", ":"))

        fetched.append((cve_id, orig_path, out_path))
        # Small delay to be polite
        time.sleep(0.1)

    # Summary to stdout
    print(json.dumps({
        "requested": args.count,
        "attempts": attempts,
        "fetched": [
            {
                "id": cid,
                "original": str(op),
                "unified": str(up)
            } for (cid, op, up) in fetched
        ]
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

