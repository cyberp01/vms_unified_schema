"""Mock GitHub Advisories data source.

Fields: ghsa_id, aliases, references, severity
"""

from typing import List, Dict


def fetch_mock_data() -> List[Dict]:
    return [
        {
            "ghsa_id": "GHSA-aaaa-bbbb-cccc",
            "aliases": ["CVE-2023-0001"],
            "references": [
                "https://github.com/org/repo/security/advisories/GHSA-aaaa-bbbb-cccc",
                "https://nvd.nist.gov/vuln/detail/CVE-2023-0001",
            ],
            "severity": "CRITICAL",
        },
        {
            "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
            "aliases": ["CVE-2022-9999"],
            "references": [
                "https://github.com/org/repo/security/advisories/GHSA-xxxx-yyyy-zzzz"
            ],
            "severity": "MODERATE",
        },
    ]


if __name__ == "__main__":
    import json

    print(json.dumps(fetch_mock_data(), indent=2))

