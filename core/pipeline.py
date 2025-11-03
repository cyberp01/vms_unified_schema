"""End-to-end pipeline: fetch -> adapt -> merge -> validate -> print."""

from __future__ import annotations

import json
from typing import Dict, List

from data_sources.mock_cveorg import fetch_mock_data as cveorg_fetch
from data_sources.mock_nvd import fetch_mock_data as nvd_fetch
from data_sources.mock_cisa import fetch_mock_data as cisa_fetch
from data_sources.mock_github import fetch_mock_data as gh_fetch

from adapters.cveorg_adapter import normalize_to_unified as cveorg_norm
from adapters.nvd_adapter import normalize_to_unified as nvd_norm
from adapters.cisa_adapter import normalize_to_unified as cisa_norm
from adapters.github_adapter import normalize_to_unified as gh_norm

from core.merger import merge_by_cve_id
from core.validator import validate_unified_cve


def run_pipeline() -> List[Dict]:
    # 1) Fetch
    raw = {
        "cveorg": cveorg_fetch(),
        "nvd": nvd_fetch(),
        "cisa": cisa_fetch(),
        "github": gh_fetch(),
    }

    # 2) Adapt
    adapted: List[Dict] = []
    adapted += [cveorg_norm(x) for x in raw["cveorg"]]
    adapted += [nvd_norm(x) for x in raw["nvd"]]
    adapted += [cisa_norm(x) for x in raw["cisa"]]
    adapted += [gh_norm(x) for x in raw["github"]]

    # 3) Merge by cve_id
    merged = merge_by_cve_id(adapted)

    # 4) Validate and print results
    for obj in merged:
        ok, err = validate_unified_cve(obj)
        cid = obj.get("cve_id")
        sev = obj.get("severity")
        if ok:
            print(f"✅ {cid} (severity={sev})")
        else:
            print(f"❌ {cid}: {err}")

    return merged


if __name__ == "__main__":
    final = run_pipeline()
    print("\nMerged output:")
    print(json.dumps(final, indent=2))

