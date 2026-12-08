"""Archive 집계: 일별 파일 → manifest / stats / history 샤드.

data/archive/
  manifest.json            {"generated", "dates": [{"date", "cve", "news"}]}  날짜 목록
  stats.json               {"days": {date: {...}}}                            날짜별 집계
  history/NN.json          {cve_id: [date, ...]}                              CVE가 저장된 날짜들 (NN = 번호 끝 두 자리)

증분 처리: 오늘·어제 날짜와 아직 집계되지 않은 날짜만 다시 계산한다.
python -m collector.build_archive [--full]
"""
import argparse
from collections import Counter

from .common import DATA, days_ago_kst, load_json, save_json, utc_iso

ARCH = DATA / "archive"
TOP_N = 10


def _dates(kind: str) -> dict:
    """{date: path} — data/<kind>/YYYY/MM/YYYY-MM-DD.json"""
    return {p.stem: p for p in sorted((DATA / kind).glob("*/*/*.json"))}


def shard_of(cid: str) -> str:
    num = cid.rsplit("-", 1)[-1]
    return num[-2:].zfill(2)


def day_stats(date: str, cves: list, news: list) -> dict:
    prio = Counter((r.get("computed") or {}).get("priority", "P4") for r in cves)
    prio_new = Counter((r.get("computed") or {}).get("priority", "P4") for r in cves if r.get("first_seen") == date)
    vendors = Counter(r["vendor"] for r in cves if r.get("vendor"))
    cwes = Counter(c for r in cves for c in (r.get("cwe") or []))
    return {
        "cve_total": len(cves),
        "cve_new": sum(1 for r in cves if r.get("first_seen") == date),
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
    all_dates = sorted(set(cve_files) | set(news_files))

    stats = {} if full else load_json(ARCH / "stats.json", {}).get("days", {})
    recent = days_ago_kst(1)
    todo = [d for d in all_dates if full or d not in stats or d >= recent]

    shard_updates = {}
    for d in todo:
        cves = load_json(cve_files[d], []) if d in cve_files else []
        news = load_json(news_files[d], []) if d in news_files else []
        stats[d] = day_stats(d, cves, news)
        for r in cves:
            shard_updates.setdefault(shard_of(r["id"]), {}).setdefault(r["id"], set()).add(d)

    stats = {d: stats[d] for d in all_dates if d in stats}
    save_json(ARCH / "stats.json", {"generated": utc_iso(), "days": stats}, compact=True)

    manifest = [{"date": d, "cve": stats[d]["cve_total"], "news": stats[d]["news"]} for d in all_dates if d in stats]
    save_json(ARCH / "manifest.json", {"generated": utc_iso(), "dates": manifest})

    for shard, ids in shard_updates.items():
        path = ARCH / "history" / f"{shard}.json"
        hist = {} if full else load_json(path, {})
        for cid, ds in ids.items():
            hist[cid] = sorted(set(hist.get(cid, [])) | ds)
        save_json(path, hist, compact=True)

    print(f"[archive] dates={len(all_dates)} recomputed={len(todo)} shards={len(shard_updates)}")
    return {"ok": True, "count": len(all_dates)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--full", action="store_true")
    main(ap.parse_args().full)
