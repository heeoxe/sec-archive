"""FIRST EPSS: 대상 CVE ID 목록의 점수 조회 (100개씩)."""
from ..common import http_get

API = "https://api.first.org/data/v1/epss"


def fetch(ids) -> dict:
    ids, out = sorted(ids), {}
    for i in range(0, len(ids), 100):
        j = http_get(API, params={"cve": ",".join(ids[i:i + 100])}).json()
        for d in j.get("data", []):
            out[d["cve"]] = {"scores": {
                "epss": round(float(d["epss"]), 5),
                "epss_percentile": round(float(d["percentile"]), 5),
            }}
    return out
