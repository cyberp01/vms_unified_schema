"""Mock CISA data source.

Fields: cve_id, known_exploited, date_added
"""

from datetime import datetime
from typing import List, Dict


def fetch_mock_data() -> List[Dict]:
    return [
        {
            "cve_id": "CVE-2023-0001",
            "known_exploited": True,
            "date_added": datetime(2023, 5, 2).strftime("%Y-%m-%d"),
        }
    ]


if __name__ == "__main__":
    import json

    print(json.dumps(fetch_mock_data(), indent=2))

