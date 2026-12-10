"""NVD API 2.0: 기간 내 신규 공개(published) CVE."""
import os
import time
from datetime import datetime

from ..common import http_get

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
ADVISORY_TAGS = {"Vendor Advisory", "Patch", "Mitigation"}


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


def _pretty(token: str) -> str:
    """cpe 토큰(palo_alto_networks) → 표시용(Palo Alto Networks)"""
    t = token.replace("\\", "").replace("_", " ").strip()
    # 짧은 토큰은 약어로 보고 대문자(ibm → IBM, php → PHP), 나머지는 첫 글자만 대문자
    return " ".join(w.upper() if len(w) <= 3 else w.capitalize() for w in t.split())


def _cpe(configs: list):
    """NVD 분석이 끝난 CVE의 영향 제품(CPE)에서 첫 번째 취약 벤더·제품."""
    for cfg in configs or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                parts = m.get("criteria", "").split(":")
                if m.get("vulnerable") and len(parts) > 4 and parts[3] not in ("*", "-"):
                    return _pretty(parts[3]), (parts[4].replace("\\", "").replace("_", " ") if parts[4] not in ("*", "-") else None)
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
            cpe_vendor, cpe_product = _cpe(c.get("configurations"))
            out[c["id"]] = {
                "cpe_vendor": cpe_vendor,      # 벤더 표기는 CNA 원문을 우선하고, 없을 때만 이 값을 씀
                "cpe_product": cpe_product,
                "description": desc,
                "published": (c.get("published") or "")[:10],
                "cwe": cwes,
                "refs": [r["url"] for r in c.get("references", [])][:10],
                # NVD가 '벤더 권고·패치·완화' 태그를 붙인 링크만 따로 (상세 패널의 조치 방안에 먼저 표시)
                "advisories": [r["url"] for r in c.get("references", [])
                               if set(r.get("tags") or []) & ADVISORY_TAGS][:5],
                "scores": {"cvss": score, "cvss_vector": vec},
            }
        per_page = j.get("resultsPerPage", 0)
        params["startIndex"] += per_page
        if per_page == 0 or params["startIndex"] >= j.get("totalResults", 0):
            break
        time.sleep(1 if key else 6)  # NVD rate limit
    return out
