"""CVE List V5 (CVEProject/cvelistV5): CNA가 등록한 영향 벤더·제품·제목.

NVD는 분석 전까지 벤더 정보가 비어 있고 제목 필드도 없다. 벤더가 비어 있는 CVE만
골라 원본 CVE 레코드를 병렬로 읽어 채운다. 벤더 표기는 Vulnrichment와 같은 CNA 원문이다.
"""
from concurrent.futures import ThreadPoolExecutor

from ..common import http_get

RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves"
MAX_IDS = 3000
WORKERS = 16
EMPTY = {"", "n/a", "unknown", "unspecified"}


def _path(cid: str) -> str:
    _, year, num = cid.split("-")
    return f"{RAW}/{year}/{int(num) // 1000}xxx/{cid}.json"


def _one(cid: str):
    try:
        j = http_get(_path(cid), retries=2, timeout=20).json()
    except Exception:
        return cid, None
    cna = j.get("containers", {}).get("cna", {})
    aff = next((a for a in cna.get("affected") or []
                if str(a.get("vendor", "")).strip().lower() not in EMPTY), {})
    rec = {
        "title": cna.get("title"),
        "vendor": (aff.get("vendor") or "").strip() or None,
        "product": (aff.get("product") or "").strip() or None,
    }
    rec = {k: v for k, v in rec.items() if v and str(v).strip().lower() not in EMPTY}
    return cid, rec or None


def fetch(ids) -> tuple:
    """반환: ({cve_id: {title, vendor, product}}, 잘림 여부)"""
    ids = sorted(set(ids), key=lambda c: tuple(int(x) for x in c.split("-")[1:]), reverse=True)  # 최신 CVE 먼저
    truncated = len(ids) > MAX_IDS
    out = {}
    with ThreadPoolExecutor(WORKERS) as ex:
        for cid, rec in ex.map(_one, ids[:MAX_IDS]):
            if rec:
                out[cid] = rec
    return out, truncated
