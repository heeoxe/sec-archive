"""공통 유틸: 경로, 날짜(KST), JSON 입출력, HTTP, meta.json 갱신."""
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


def save_json(path, obj, compact=False):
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
        if r.status_code in (429, 500, 502, 503, 504) and i < retries - 1:
            wait = r.headers.get("Retry-After")
            time.sleep(int(wait) if wait and wait.isdigit() else 5 * (i + 1))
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
    save_json(path, meta)


def is_empty(v) -> bool:
    return v is None or v == "" or v == [] or v == {}
