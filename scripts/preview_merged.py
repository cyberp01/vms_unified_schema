"""Preview merged Unified CVE v2 objects without validation.

Fetches mock data, adapts via adapters, merges by cve_id, and prints JSON.
Useful when jsonschema isn't installed, or for quick DB-ready inspection.
"""

from __future__ import annotations

import json
from typing import Dict, List
import os
import sys

# Ensure project root is importable when run as a script
sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from data_sources.mock_cveorg import fetch_mock_data as cveorg_fetch
from data_sources.mock_nvd import fetch_mock_data as nvd_fetch
from data_sources.mock_cisa import fetch_mock_data as cisa_fetch
from data_sources.mock_github import fetch_mock_data as gh_fetch

from adapters.cveorg_adapter import normalize_to_unified as cveorg_norm
from adapters.nvd_adapter import normalize_to_unified as nvd_norm
from adapters.cisa_adapter import normalize_to_unified as cisa_norm
from adapters.github_adapter import normalize_to_unified as gh_norm

from core.merger import merge_by_cve_id

try:
    # Optional: validate merged objects against schema
    from core.validator import validate_unified_cve  # type: ignore

    HAVE_VALIDATOR = True
    VALIDATOR_ERR = None
except Exception as _e:  # pragma: no cover - optional dependency
    HAVE_VALIDATOR = False
    VALIDATOR_ERR = str(_e)


def main() -> List[Dict]:
    raw = {
        "cveorg": cveorg_fetch(),
        "nvd": nvd_fetch(),
        "cisa": cisa_fetch(),
        "github": gh_fetch(),
    }

    adapted: List[Dict] = []
    adapted += [cveorg_norm(x) for x in raw["cveorg"]]
    adapted += [nvd_norm(x) for x in raw["nvd"]]
    adapted += [cisa_norm(x) for x in raw["cisa"]]
    adapted += [gh_norm(x) for x in raw["github"]]

    merged = merge_by_cve_id(adapted)

    # Validate if validator is available
    if HAVE_VALIDATOR:
        import sys

        all_ok = True
        for obj in merged:
            ok, err = validate_unified_cve(obj)
            if not ok:
                all_ok = False
                sys.stderr.write(f"INVALID {obj.get('cve_id')}: {err}\n")
        if all_ok:
            sys.stderr.write("All merged CVEs are VALID according to schema.\n")
    else:
        # Best-effort notice
        import sys

        sys.stderr.write(
            "[warn] Validator unavailable. Install jsonschema to enable validation.\n"
        )

    print(json.dumps(merged, indent=2))
    return merged


if __name__ == "__main__":
    main()
