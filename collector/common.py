"""공통 유틸: 경로, 날짜(KST), JSON 입출력, HTTP, meta.json 갱신."""
import gzip
import hashlib
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

KST = timezone(timedelta(hours=9))
ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
SCHEMA_VERSION = 1
INDEX_DAYS = 30
UA = {"User-Agent": "sec-archive-collector (+https://github.com/heeoxe/sec-archive)"}


def now_kst() -> datetime:
    return datetime.now(KST)


def today_kst() -> str:
    return now_kst().date().isoformat()


def days_ago_kst(n: int) -> str:
    return (now_kst() - timedelta(days=n)).date().isoformat()


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha1(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8")).hexdigest()


def load_json(path, default):
    p = Path(path)
    if not p.exists():
        return default
    with p.open(encoding="utf-8") as f:
        return json.load(f)


def save_json(path, obj, compact=True):
    """기본은 공백 없는 JSON(용량 절약). 사람이 자주 여는 파일만 compact=False."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as f:
        if compact:
            json.dump(obj, f, ensure_ascii=False, separators=(",", ":"))
        else:
            json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")


def daily_path(kind: str, date: str) -> Path:
    y, m, _ = date.split("-")
    return DATA / kind / y / m / f"{date}.json"


def bundle_path(kind: str, month: str) -> Path:
    """1년 지난 일별 파일을 월 단위로 묶은 파일: data/<kind>/YYYY/YYYY-MM.json.gz"""
    return DATA / kind / month[:4] / f"{month}.json.gz"


_bundles = {}


def load_bundle(kind: str, month: str) -> dict:
    """{date: [records]} — 없으면 빈 dict (프로세스 안에서 캐시)"""
    key = (kind, month)
    if key not in _bundles:
        p = bundle_path(kind, month)
        if p.exists():
            with gzip.open(p, "rt", encoding="utf-8") as f:
                _bundles[key] = json.load(f)
        else:
            _bundles[key] = {}
    return _bundles[key]


def load_daily(kind: str, date: str) -> list:
    """일별 파일을 읽고, 이미 월 단위로 묶였으면 묶음에서 꺼냄."""
    p = daily_path(kind, date)
    if p.exists():
        return load_json(p, [])
    return load_bundle(kind, date[:7]).get(date, [])


def gh_headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    tok = os.environ.get("GITHUB_TOKEN")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def http_get(url, params=None, headers=None, retries=3, timeout=30):
    h = dict(UA)
    h.update(headers or {})
    for i in range(retries):
        r = requests.get(url, params=params, headers=h, timeout=timeout)
        # NVD는 요청 한도를 넘으면 429가 아니라 403을 돌려줌 → NVD에 한해 403도 잠시 쉬었다 재시도
        throttled = r.status_code in (429, 500, 502, 503, 504) or (r.status_code == 403 and "nvd.nist.gov" in url)
        if throttled and i < retries - 1:
            wait = r.headers.get("Retry-After")
            time.sleep(int(wait) if wait and wait.isdigit() else (30 if r.status_code == 403 else 5) * (i + 1))
            continue
        r.raise_for_status()
        return r


def update_meta(results: dict):
    """results: {"kev": {"ok": True, "count": 3}, ...}"""
    path = DATA / "meta.json"
    meta = load_json(path, {})
    meta["schema_version"] = SCHEMA_VERSION
    meta["last_run"] = utc_iso()
    meta.setdefault("sources", {})
    for k, v in results.items():
        meta["sources"][k] = {**v, "at": utc_iso()}
    save_json(path, meta, compact=False)


def is_empty(v) -> bool:
    return v is None or v == "" or v == [] or v == {}


NO_VENDOR = {"", "n/a", "unknown", "unspecified"}


def pick_affected(cna: dict) -> dict:
    """CVE 레코드 affected 목록에서 대표 제품 1개 선택.

    CNA가 '영향 없음' 제품을 앞에 적는 경우가 있음 (예: Palo Alto는 Cloud NGFW를 영향 없음으로 맨 앞에 둠)
    → 실제로 영향 있는 항목을 우선하고, 영향 표시가 아예 없는 레코드(예: Mozilla는 수정 버전만 적음)는 첫 항목을 씀.
    """
    cands = [a for a in cna.get("affected") or [] if str(a.get("vendor") or "").strip().lower() not in NO_VENDOR]
    hit = lambda a: a.get("defaultStatus") == "affected" or any(v.get("status") == "affected" for v in a.get("versions") or [])
    return next((a for a in cands if hit(a)), cands[0] if cands else {})
