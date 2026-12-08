"""NVD API 2.0: 기간 내 신규 공개(published) CVE."""
import os
import time
from datetime import datetime

from ..common import http_get

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _fmt(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")  # UTC 기준


def _cvss(metrics: dict):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key) or []
        if not arr:
            continue
        m = next((x for x in arr if x.get("type") == "Primary"), arr[0])
        d = m.get("cvssData", {})
        return d.get("baseScore"), d.get("vectorString")
    return None, None


def fetch(start_utc: datetime, end_utc: datetime) -> dict:
    key = os.environ.get("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    params = {
        "pubStartDate": _fmt(start_utc),
        "pubEndDate": _fmt(end_utc),
        "resultsPerPage": 2000,
        "startIndex": 0,
    }
    out = {}
    while True:
        j = http_get(NVD_URL, params=params, headers=headers, timeout=90).json()
        for item in j.get("vulnerabilities", []):
            c = item["cve"]
            if c.get("vulnStatus") == "Rejected":
                continue
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), None)
            score, vec = _cvss(c.get("metrics", {}))
            cwes = sorted({
                d["value"]
                for w in c.get("weaknesses", [])
                for d in w.get("description", [])
                if d.get("value", "").startswith("CWE-")
            })
            out[c["id"]] = {
                "description": desc,
                "published": (c.get("published") or "")[:10],
                "cwe": cwes,
                "refs": [r["url"] for r in c.get("references", [])][:10],
                "scores": {"cvss": score, "cvss_vector": vec},
            }
        per_page = j.get("resultsPerPage", 0)
        params["startIndex"] += per_page
        if per_page == 0 or params["startIndex"] >= j.get("totalResults", 0):
            break
        time.sleep(1 if key else 6)  # NVD rate limit
    return out
