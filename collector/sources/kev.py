"""CISA KEV: dateAdded가 since_date 이후인 항목."""
from ..common import http_get

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch(since_date: str) -> dict:
    data = http_get(KEV_URL, timeout=60).json()
    out = {}
    for v in data.get("vulnerabilities", []):
        if v.get("dateAdded", "") < since_date:
            continue
        out[v["cveID"]] = {
            "title": v.get("vulnerabilityName"),
            "description": v.get("shortDescription"),
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "cwe": v.get("cwes") or [],
            "scores": {
                "kev": True,
                "kev_date_added": v.get("dateAdded"),
                "kev_due_date": v.get("dueDate"),
                "kev_ransomware": v.get("knownRansomwareCampaignUse") == "Known",
                "kev_action": v.get("requiredAction"),   # CISA가 요구하는 조치 문구
            },
        }
    return out
