"""CVE 수집 → 출처 병합 → 이전 레코드와 병합 → 우선순위/AI → 일별 파일·index·seen 저장.

python -m collector.collect_cve [--lookback-days 2] [--no-ai]
"""
import argparse
import copy
import sys
from datetime import datetime, timedelta, timezone

from . import ai, build_archive, priority
from .common import (DATA, INDEX_DAYS, daily_path, days_ago_kst, is_empty, load_json, now_kst,
                     save_json, today_kst, update_meta)
from .sources import epss, ghsa, kev, nvd, vulnrichment

SEEN = DATA / "cve" / "seen.json"     # {cve_id: {"f": first_seen, "u": last_updated}}
INDEX = DATA / "cve" / "index.json"
SOURCE_ORDER = ["nvd", "vulnrichment", "kev", "ghsa"]  # 텍스트 필드는 앞 출처 우선
MAX_AI = 40
PRIO_RANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
TRACKED = ("title", "description", "vendor", "product", "published", "cwe", "refs", "scores", "sources")


def fill(rec: dict, part: dict):
    """텍스트 필드는 비어 있을 때만 채우고, scores는 값이 있으면 덮어씀."""
    for k, v in part.items():
        if k == "scores":
            sc = rec.setdefault("scores", {})
            for sk, sv in v.items():
                if not is_empty(sv):
                    sc[sk] = sv
        elif is_empty(rec.get(k)) and not is_empty(v):
            rec[k] = v


class PriorStore:
    """seen.json이 가리키는 일별 파일에서 이전 레코드를 읽어옴 (파일 단위 캐시)."""

    def __init__(self):
        self.cache = {}

    def get(self, cid, entry):
        if not entry:
            return None
        date = entry["u"]
        if date not in self.cache:
            self.cache[date] = {r["id"]: r for r in load_json(daily_path("cve", date), [])}
        rec = self.cache[date].get(cid)
        return copy.deepcopy(rec) if rec else None


def slim(rec: dict) -> dict:
    s = rec.get("scores", {})
    return {
        "id": rec["id"], "title": rec.get("title"), "vendor": rec.get("vendor"),
        "product": rec.get("product"), "cvss": s.get("cvss"), "epss": s.get("epss"),
        "kev": bool(s.get("kev")), "priority": rec["computed"]["priority"],
        "first_seen": rec["first_seen"], "last_updated": rec["last_updated"],
        "tags": (rec.get("ai") or {}).get("tags", []),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lookback-days", type=int, default=2)
    ap.add_argument("--no-ai", action="store_true")
    ap.add_argument("--refresh-epss", action="store_true", help="30일 목록 전체 EPSS 재조회 (기본: 매주 월요일)")
    args = ap.parse_args()

    today = today_kst()
    since_date = days_ago_kst(args.lookback_days)
    now_utc = datetime.now(timezone.utc)
    start_utc = now_utc - timedelta(days=args.lookback_days)

    jobs = {
        "nvd": lambda: nvd.fetch(start_utc, now_utc),
        "vulnrichment": lambda: vulnrichment.fetch(start_utc.strftime("%Y-%m-%dT%H:%M:%SZ")),
        "kev": lambda: kev.fetch(since_date),
        "ghsa": lambda: ghsa.fetch(since_date),
    }
    status, per_source = {}, {}
    for name in SOURCE_ORDER:
        try:
            per_source[name] = jobs[name]()
            status[name] = {"ok": True, "count": len(per_source[name])}
        except Exception as e:  # 한 출처 실패가 전체를 막지 않게
            per_source[name] = {}
            status[name] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}
        print(f"[{name}] {status[name]}")

    # 1) 오늘 수집분 출처 병합
    fresh = {}
    for name in SOURCE_ORDER:
        for cid, part in per_source[name].items():
            rec = fresh.setdefault(cid, {"id": cid, "sources": []})
            fill(rec, part)
            rec["sources"].append(name)

    # 2) EPSS
    try:
        scores = epss.fetch(fresh.keys())
        for cid, part in scores.items():
            fill(fresh[cid], part)
        status["epss"] = {"ok": True, "count": len(scores)}
    except Exception as e:
        status["epss"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}
    print(f"[epss] {status['epss']}")

    # 3) 이전 레코드와 병합, 변경 없는 재수집은 제외
    seen = load_json(SEEN, {})
    prior_store = PriorStore()
    changed = []
    for cid, new in fresh.items():
        prior = prior_store.get(cid, seen.get(cid))
        if prior:
            rec = copy.deepcopy(prior)
            rec["sources"] = sorted(set(prior.get("sources", [])) | set(new["sources"]))
            fill(rec, {k: v for k, v in new.items() if k not in ("id", "sources")})
            if all(rec.get(k) == prior.get(k) for k in TRACKED):
                continue
        else:
            rec = new
            rec["sources"] = sorted(set(rec["sources"]))
        rec["first_seen"] = seen.get(cid, {}).get("f", today)
        rec["last_updated"] = today
        rec["computed"] = priority.compute(rec)
        changed.append(rec)

    # 3-1) EPSS 주간 갱신: 30일 목록 중 오늘 안 바뀐 CVE의 EPSS를 다시 조회
    #      우선순위가 바뀐 건만 스냅샷으로 저장하고, 나머지는 index의 epss 값만 갱신
    epss_only = {}
    if args.refresh_epss or now_kst().weekday() == 0:
        changed_ids = {r["id"] for r in changed}
        targets = [r["id"] for r in load_json(INDEX, []) if r["id"] not in changed_ids]
        try:
            fresh_epss = epss.fetch(targets)
            reprio = 0
            for cid, part in fresh_epss.items():
                prior = prior_store.get(cid, seen.get(cid))
                if not prior:
                    continue
                rec = copy.deepcopy(prior)
                rec.setdefault("scores", {}).update(part["scores"])
                comp = priority.compute(rec)
                if comp["priority"] != (prior.get("computed") or {}).get("priority"):
                    rec["computed"] = comp
                    rec["last_updated"] = today
                    changed.append(rec)
                    reprio += 1
                else:
                    epss_only[cid] = part["scores"]["epss"]
            status["epss_refresh"] = {"ok": True, "count": len(fresh_epss), "reprioritized": reprio}
        except Exception as e:
            status["epss_refresh"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}
        print(f"[epss_refresh] {status['epss_refresh']}")

    # 4) AI 요약 (P1/P2, 미생성 건만)
    if ai.enabled() and not args.no_ai:
        targets = [r for r in changed if r["computed"]["priority"] in ("P1", "P2") and not r.get("ai")]
        targets.sort(key=lambda r: PRIO_RANK[r["computed"]["priority"]])
        done = 0
        for r in targets[:MAX_AI]:
            try:
                r["ai"] = ai.summarize_cve(r)
                done += 1
            except Exception as e:
                print(f"[ai] {r['id']} 실패: {e}")
        status["ai_cve"] = {"ok": True, "count": done}

    # 5) 저장: 일별 파일(같은 날 재실행 시 병합) → seen → index
    dpath = daily_path("cve", today)
    daily = {r["id"]: r for r in load_json(dpath, [])}
    for r in changed:
        daily[r["id"]] = r
    if daily:
        save_json(dpath, sorted(daily.values(), key=lambda r: r["id"]))

    for r in changed:
        seen[r["id"]] = {"f": r["first_seen"], "u": today}
    save_json(SEEN, seen, compact=True)

    cutoff = days_ago_kst(INDEX_DAYS)
    index = {r["id"]: r for r in load_json(INDEX, [])}
    for r in changed:
        index[r["id"]] = slim(r)
    for cid, v in epss_only.items():
        if cid in index:
            index[cid]["epss"] = v
    rows = [r for r in index.values() if r["last_updated"] >= cutoff]
    # 정렬: 우선순위 ↑, 최근 갱신 ↓, ID ↓ (stable sort 3단)
    rows.sort(key=lambda r: r["id"], reverse=True)
    rows.sort(key=lambda r: r["last_updated"], reverse=True)
    rows.sort(key=lambda r: PRIO_RANK[r["priority"]])
    save_json(INDEX, rows)

    status["cve_changed"] = {"ok": True, "count": len(changed)}
    try:
        status["archive"] = build_archive.main()
    except Exception as e:
        status["archive"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}
    update_meta(status)
    print(f"changed={len(changed)} index={len(rows)}")

    if not any(status[n]["ok"] for n in SOURCE_ORDER):
        sys.exit(1)


if __name__ == "__main__":
    main()
