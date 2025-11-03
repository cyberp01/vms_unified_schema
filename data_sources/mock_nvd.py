"""Mock NVD data source.

Fields: id, descriptions, metrics.cvssV3.baseScore
"""

from typing import List, Dict


def fetch_mock_data() -> List[Dict]:
    return [
        {
            "id": "CVE-2023-0001",
            "descriptions": [
                {"lang": "en", "value": "Example component has a buffer overflow."}
            ],
            "metrics": {"cvssV3": {"baseScore": 9.8}},
        },
        {
            "id": "CVE-2022-9999",
            "descriptions": [
                {"lang": "en", "value": "Widget parser path traversal vulnerability."}
            ],
            "metrics": {"cvssV3": {"baseScore": 5.3}},
        },
    ]


if __name__ == "__main__":
    import json

    print(json.dumps(fetch_mock_data(), indent=2))

