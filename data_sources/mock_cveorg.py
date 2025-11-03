"""Mock CVE.org data source.

Fields: cve_id, summary, published_date
"""

from datetime import datetime, timedelta
from typing import List, Dict


def fetch_mock_data() -> List[Dict]:
    base = datetime(2023, 5, 1)
    return [
        {
            "cve_id": "CVE-2023-0001",
            "summary": "Buffer overflow in example component allows code execution.",
            "published_date": (base).strftime("%Y-%m-%d"),
        },
        {
            "cve_id": "CVE-2022-9999",
            "summary": "Path traversal in widget parser.",
            "published_date": (base - timedelta(days=30)).strftime("%Y-%m-%d"),
        },
    ]


if __name__ == "__main__":
    import json

    print(json.dumps(fetch_mock_data(), indent=2))

