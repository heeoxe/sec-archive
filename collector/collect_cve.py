"""CVE 수집 → 출처 병합 → 이전 레코드와 병합 → 우선순위/AI → 일별 파일·index·seen 저장.

python -m collector.collect_cve [--lookback-days 2] [--no-ai]
"""
import argparse
import copy
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import ai, build_archive, priority
from .common import (DATA, INDEX_DAYS, daily_path, days_ago_kst, is_empty, load_daily, load_json,
                     now_kst, save_json, today_kst, update_meta)
from .sources import cvelist, epss, ghsa, kev, nvd, vulnrichment

SEEN = DATA / "cve" / "seen.json"     # {cve_id: {"f": first_seen, "u": last_updated}}
INDEX = DATA / "cve" / "index.json"
UPGRADES = DATA / "cve" / "upgrades.json"  # {수집일: [[cve_id, 이전 우선순위, 새 우선순위], ...]} 최근 14일 — 일일 브리프용
SOURCE_ORDER = ["nvd", "vulnrichment", "kev", "ghsa"]  # 텍스트 필드는 앞 출처 우선
MAX_AI = 100
PRIO_RANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
TRACKED = ("title", "description", "vendor", "product", "published", "cwe", "refs", "scores", "sources")
TMP_KEYS = ("cpe_vendor", "cpe_product")  # 병합 중에만 쓰고 저장하지 않음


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
            self.cache[date] = {r["id"]: r for r in load_daily("cve", date)}
        rec = self.cache[date].get(cid)
        return copy.deepcopy(rec) if rec else None


def _neg_id(cid: str) -> tuple:
    _, y, n = cid.split("-")
    return (-int(y), -int(n))


def _neg_date(d: str) -> int:
    return -int((d or "0").replace("-", ""))


UPGRADED = []


def note_upgrade(cid: str, prior, rec: dict):
    """이전 레코드보다 우선순위가 올라간 경우 기록 (P2 이상으로 올라간 것만)"""
    old = ((prior or {}).get("computed") or {}).get("priority")
    new = rec["computed"]["priority"]
    if old and new in ("P1", "P2") and PRIO_RANK[new] < PRIO_RANK.get(old, 3):
        UPGRADED.append((cid, old, new))


def slim(rec: dict) -> dict:
    s = rec.get("scores", {})
    return {
        "id": rec["id"], "title": rec.get("title"), "vendor": rec.get("vendor"),
        "product": rec.get("product"), "cvss": s.get("cvss"), "epss": s.get("epss"),
        "kev": bool(s.get("kev")), "priority": rec["computed"]["priority"],
        "published": rec.get("published"),
        "first_seen": rec["first_seen"], "last_updated": rec["last_updated"],
        "tags": (rec.get("ai") or {}).get("tags", []),
    }


FIXES = Path(__file__).parent / "fixes_product_2026-12.json"


def apply_product_fixes():
    """1회성 보정: 대표 제품을 '영향 없음' 항목으로 잘못 고른 기존 레코드 수정 (pick_affected 도입 전 수집분).
    파일 형식 {cve_id: [잘못된 제품, 올바른 제품]}. 저장된 값이 잘못된 값일 때만 바꾸므로 여러 번 실행돼도 안전. 30일이 지나면 이 함수와 파일은 삭제해도 됨."""
    fixes = load_json(FIXES, {})
    if not fixes:
        return
    seen = load_json(SEEN, {})
    by_date = {}
    for cid, f in fixes.items():
        if cid in seen:
            by_date.setdefault(seen[cid]["u"], {})[cid] = f
    n = 0
    for date, fx in by_date.items():
        rows = load_daily("cve", date)
        hit = False
        for r in rows:
            f = fx.get(r["id"])
            if f and r.get("product") == f[0]:
                r["product"] = f[1]
                hit = True
                n += 1
        if hit:
            save_json(daily_path("cve", date), rows)
    index = load_json(INDEX, [])
    if any(r["id"] in fixes and r.get("product") == fixes[r["id"]][0] for r in index):
        for r in index:
            f = fixes.get(r["id"])
            if f and r.get("product") == f[0]:
                r["product"] = f[1]
        save_json(INDEX, index)
    print(f"[fix] product 보정 {n}건")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lookback-days", type=int, default=2)
    ap.add_argument("--no-ai", action="store_true")
    ap.add_argument("--refresh-epss", action="store_true", help="30일 목록 전체 EPSS 재조회 (기본: 매주 월요일)")
    args = ap.parse_args()
    apply_product_fixes()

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
            if name == "vulnrichment" and vulnrichment.LAST["truncated"]:
                status[name]["truncated"] = True  # 상한에 걸려 일부 누락 가능 → 화면에 경고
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

    # 1-1) 벤더 보완: 벤더가 빈 CVE는 CVE List(CNA 원문)에서, 그래도 없으면 NVD CPE에서 채움
    #      30일 목록에 벤더 없이 남아 있는 예전 CVE도 같이 보완 대상에 넣음 (하루 상한 내에서 점차 채워짐)
    seen = load_json(SEEN, {})
    prior_store = PriorStore()
    index_rows = load_json(INDEX, [])
    need = {cid for cid, r in fresh.items() if is_empty(r.get("vendor"))}
    need |= {r["id"] for r in index_rows if not r.get("vendor")}
    try:
        found, cut = cvelist.fetch(need)
        for cid, part in found.items():
            if cid not in fresh:  # 오늘 수집분이 아닌 예전 CVE: 이전 레코드 기준으로 보완
                prior = prior_store.get(cid, seen.get(cid))
                if not prior:
                    continue
                fresh[cid] = {"id": cid, "sources": []}
            fill(fresh[cid], part)
            fresh[cid]["sources"].append("cvelist")
        status["cvelist"] = {"ok": True, "count": len(found), **({"truncated": True} if cut else {})}
    except Exception as e:
        status["cvelist"] = {"ok": False, "error": f"{type(e).__name__}: {e}"[:200]}
    print(f"[cvelist] {status['cvelist']}")
    for r in fresh.values():
        if is_empty(r.get("vendor")) and r.get("cpe_vendor"):
            r["vendor"] = r["cpe_vendor"]
            if is_empty(r.get("product")):
                r["product"] = r.get("cpe_product")
        for k in TMP_KEYS:
            r.pop(k, None)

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
        note_upgrade(cid, prior, rec)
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
                    note_upgrade(cid, prior, rec)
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
    save_json(SEEN, seen)

    cutoff = days_ago_kst(INDEX_DAYS)
    index = {r["id"]: r for r in load_json(INDEX, [])}
    for cid, row in index.items():  # 예전 index 행에 published가 없으면 이전 레코드에서 채움 (1회성 이전)
        if "published" not in row:
            prior = prior_store.get(cid, seen.get(cid))
            row["published"] = (prior or {}).get("published")
    for r in changed:
        index[r["id"]] = slim(r)
    for cid, v in epss_only.items():
        if cid in index:
            index[cid]["epss"] = v
    rows = [r for r in index.values() if r["last_updated"] >= cutoff]
    # 정렬: 우선순위 ↑, 처음 수집일 ↓, CVE 번호 ↓ (번호는 문자열이 아닌 숫자로 비교)
    rows.sort(key=lambda r: (PRIO_RANK[r["priority"]], _neg_date(r["first_seen"]), *_neg_id(r["id"])))
    save_json(INDEX, rows)

    ups = {d: v for d, v in load_json(UPGRADES, {}).items() if d >= days_ago_kst(14)}
    ups[today] = sorted({tuple(u) for u in ups.get(today, []) + UPGRADED}, key=lambda u: (PRIO_RANK[u[2]], u[0]))
    save_json(UPGRADES, {d: [list(u) for u in v] for d, v in sorted(ups.items())})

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
