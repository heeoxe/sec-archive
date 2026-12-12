"""Archive 집계: 일별 파일 → manifest / stats / history 샤드.

data/archive/
  manifest.json            {"generated", "dates": [{"date", "cve", "cve_new", "cve_pub", "news"}]}  날짜 목록
                           cve: 그날 저장된 전체(처음 수집 + 기존 갱신), cve_new: 처음 수집,
                           cve_pub: 처음 수집 중 최근 2일 안에 공개된 것(= 그날의 신규 공개)
  stats.json               {"days": {date: {...}}}                            날짜별 집계
                           *_pub(prio_pub, vendors_pub, cwe_pub): 신규 공개 기준 — Archive Trends가 사용
  history/NN.json          {cve_id: [date, ...]}                              CVE가 저장된 날짜들 (NN = 번호 끝 두 자리)

증분 처리: 오늘·어제 날짜와 아직 집계되지 않은 날짜만 다시 계산한다.
보관 정리: 365일이 지난 달의 일별 파일은 data/<kind>/YYYY/YYYY-MM.json.gz 하나로 묶는다.
python -m collector.build_archive [--full]
"""
import argparse
import gzip
import json
from collections import Counter
from datetime import date as _date, timedelta

from .common import DATA, bundle_path, days_ago_kst, load_daily, load_json, save_json, utc_iso

ARCH = DATA / "archive"
TOP_N = 10
BUNDLE_AFTER_DAYS = 365


def _dates(kind: str) -> dict:
    """{date: path} — data/<kind>/YYYY/MM/YYYY-MM-DD.json"""
    return {p.stem: p for p in sorted((DATA / kind).glob("*/*/*.json"))}


def _bundled_dates(kind: str) -> set:
    """이미 묶인 월 파일에 들어 있는 날짜들 (--full 재계산용)"""
    out = set()
    for p in (DATA / kind).glob("*/*.json.gz"):
        with gzip.open(p, "rt", encoding="utf-8") as f:
            out |= set(json.load(f))
    return out


def bundle_old_months(kind: str) -> int:
    """365일 지난 달의 일별 파일 → 월 묶음(.json.gz). 기존 묶음이 있으면 합침. 묶은 일별 파일 수 반환."""
    cutoff_month = days_ago_kst(BUNDLE_AFTER_DAYS)[:7]
    by_month = {}
    for p in (DATA / kind).glob("*/*/*.json"):
        if p.stem[:7] < cutoff_month:
            by_month.setdefault(p.stem[:7], []).append(p)
    moved = 0
    for month, files in by_month.items():
        bp = bundle_path(kind, month)
        bundle = {}
        if bp.exists():
            with gzip.open(bp, "rt", encoding="utf-8") as f:
                bundle = json.load(f)
        for p in files:
            bundle[p.stem] = load_json(p, [])
        bp.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(bp, "wt", encoding="utf-8", compresslevel=9) as f:
            json.dump(dict(sorted(bundle.items())), f, ensure_ascii=False, separators=(",", ":"))
        for p in files:                      # 묶음 저장이 끝난 뒤에만 원본 삭제
            p.unlink()
        moved += len(files)
        if not any(p.parent.iterdir()):
            p.parent.rmdir()
    return moved


def recompact(kind: str) -> int:
    """예전에 들여쓰기로 저장된 일별 파일을 공백 없는 형태로 다시 저장 (한 번만 해당)."""
    n = 0
    for p in (DATA / kind).glob("*/*/*.json"):
        with p.open("rb") as f:
            head = f.read(2)
        if head in (b"[\n", b"{\n"):
            save_json(p, load_json(p, []))
            n += 1
    return n


def shard_of(cid: str) -> str:
    num = cid.rsplit("-", 1)[-1]
    return num[-2:].zfill(2)


def day_stats(date: str, cves: list, news: list) -> dict:
    prio = Counter((r.get("computed") or {}).get("priority", "P4") for r in cves)
    prio_new = Counter((r.get("computed") or {}).get("priority", "P4") for r in cves if r.get("first_seen") == date)
    vendors = Counter(r["vendor"] for r in cves if r.get("vendor"))
    cwes = Counter(c for r in cves for c in (r.get("cwe") or []))
    since = (_date.fromisoformat(date) - timedelta(days=2)).isoformat()
    # 신규 공개: 그날 처음 수집 + 최근 2일 안에 공개 (예전 CVE가 뒤늦게 대량 유입돼도 추이가 튀지 않게 Trends는 이 기준 사용)
    pub = [r for r in cves if r.get("first_seen") == date and (r.get("published") or "") >= since]
    prio_pub = Counter((r.get("computed") or {}).get("priority", "P4") for r in pub)
    return {
        "cve_total": len(cves),
        "cve_new": sum(1 for r in cves if r.get("first_seen") == date),
        "cve_pub": len(pub),
        "prio_pub": {p: prio_pub.get(p, 0) for p in ("P1", "P2", "P3", "P4")},
        "vendors_pub": dict(Counter(r["vendor"] for r in pub if r.get("vendor")).most_common(TOP_N)),
        "cwe_pub": dict(Counter(c for r in pub for c in (r.get("cwe") or [])).most_common(TOP_N)),
        "prio": {p: prio.get(p, 0) for p in ("P1", "P2", "P3", "P4")},          # 그날 저장된 전체(신규+변경)
        "prio_new": {p: prio_new.get(p, 0) for p in ("P1", "P2", "P3", "P4")},  # 그날 처음 수집된 것만
        "kev_new": sum(1 for r in cves if (r.get("scores") or {}).get("kev_date_added") == date),
        "news": len(news),
        "news_cve_linked": sum(1 for n in news if n.get("related_cve")),
        "vendors": dict(vendors.most_common(TOP_N)),
        "cwe": dict(cwes.most_common(TOP_N)),
    }


def main(full: bool = False):
    cve_files, news_files = _dates("cve"), _dates("news")
    stats = {} if full else load_json(ARCH / "stats.json", {}).get("days", {})
    # 이미 묶인 날짜는 파일 목록에 없으므로 기존 집계(또는 --full이면 묶음 내용)로 유지
    bundled = (_bundled_dates("cve") | _bundled_dates("news")) if full else set(stats)
    all_dates = sorted(set(cve_files) | set(news_files) | bundled)

    recent = days_ago_kst(1)
    # 신규 공개 집계(prio_pub)가 없는 예전 집계도 다시 계산 (필드 추가 이전 날짜 1회성 보정)
    todo = [d for d in all_dates if full or d not in stats or d >= recent or "prio_pub" not in stats[d]]

    shard_updates = {}
    for d in todo:
        cves = load_daily("cve", d)
        news = load_daily("news", d)
        stats[d] = day_stats(d, cves, news)
        for r in cves:
            shard_updates.setdefault(shard_of(r["id"]), {}).setdefault(r["id"], set()).add(d)

    stats = {d: stats[d] for d in all_dates if d in stats}
    save_json(ARCH / "stats.json", {"generated": utc_iso(), "days": stats})

    manifest = [{"date": d, "cve": stats[d]["cve_total"], "cve_new": stats[d].get("cve_new"),
                 "cve_pub": stats[d].get("cve_pub"), "news": stats[d]["news"]} for d in all_dates if d in stats]
    save_json(ARCH / "manifest.json", {"generated": utc_iso(), "dates": manifest})

    for shard, ids in shard_updates.items():
        path = ARCH / "history" / f"{shard}.json"
        hist = {} if full else load_json(path, {})
        for cid, ds in ids.items():
            hist[cid] = sorted(set(hist.get(cid, [])) | ds)
        save_json(path, hist)

    recompact("cve"); recompact("news")
    moved = bundle_old_months("cve") + bundle_old_months("news")

    print(f"[archive] dates={len(all_dates)} recomputed={len(todo)} shards={len(shard_updates)} bundled={moved}")
    return {"ok": True, "count": len(all_dates), "bundled": moved}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--full", action="store_true")
    main(ap.parse_args().full)
