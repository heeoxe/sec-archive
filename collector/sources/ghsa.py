"""GitHub Advisory DB: since_date 이후 공개된 reviewed advisory 중 CVE ID가 있는 것."""
from ..common import gh_headers, http_get

API = "https://api.github.com/advisories"


def _cvss(a: dict):
    sev = a.get("cvss_severities") or {}
    for k in ("cvss_v4", "cvss_v3"):
        s = sev.get(k) or {}
        if s.get("score"):
            return s["score"], s.get("vector_string")
    old = a.get("cvss") or {}  # 구버전 필드
    return old.get("score"), old.get("vector_string")


def fetch(since_date: str) -> dict:
    url, params = API, {"type": "reviewed", "published": f">={since_date}", "per_page": 100}
    out = {}
    while url:
        r = http_get(url, params=params, headers=gh_headers())
        for a in r.json():
            cid = a.get("cve_id")
            if not cid:
                continue
            vulns = a.get("vulnerabilities") or []
            pkg = (vulns[0].get("package") or {}) if vulns else {}
            score, vec = _cvss(a)
            out[cid] = {
                "title": a.get("summary"),
                "description": (a.get("description") or "")[:1000],
                "vendor": pkg.get("ecosystem"),
                "product": pkg.get("name"),
                "published": (a.get("published_at") or "")[:10],
                "cwe": [c["cwe_id"] for c in a.get("cwes") or [] if c.get("cwe_id")],
                "refs": [a["html_url"]] if a.get("html_url") else [],
                "scores": {"cvss": score, "cvss_vector": vec},
            }
        url = r.links.get("next", {}).get("url")
        params = None  # next URL에 쿼리 포함
    return out
