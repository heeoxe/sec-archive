"""일일 브리프: 공개일(UTC) 하루 단위로 핵심 숫자·꼭 볼 CVE·관련 뉴스 + AI 총평.

data/daily/
  YYYY-MM-DD.json   그날 브리프 (같은 날 다시 수집하면 덮어씀)
  index.json        [{date, headline, n, p1, p2, kev, up}] 최신순 — 화면의 날짜 이동용

기준일: 수집 시각(UTC)에서 12시간을 뺀 날짜. 07:00 KST(22:00 UTC) 수집이면 그날 UTC 날짜,
수집이 늦어져 UTC 자정을 넘겨도 전날을 기준일로 잡는다.
python -m collector.build_daily [--date YYYY-MM-DD] [--no-ai]
"""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone

from . import ai
from .common import DATA, load_json, save_json, today_kst, utc_iso

OUT = DATA / "daily"
PRANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
MAX_LIST = 15   # 화면·AI 입력에 넣는 CVE 수
MAX_NEWS = 10


def base_date() -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=12)).date().isoformat()


def _row(r: dict) -> dict:
    return {k: r.get(k) for k in ("id", "title", "vendor", "product", "priority", "cvss", "epss", "kev")}


def build(date: str) -> dict:
    idx = load_json(DATA / "cve" / "index.json", [])
    by_id = {r["id"]: r for r in idx}
    pub = [r for r in idx if (r.get("published") or "")[:10] == date]
    prio = Counter(r["priority"] for r in pub)

    # KEV: CISA 등재일 기준 (build_archive가 수집일별로 모아 둔 목록에서)
    kev_ids = set()
    for v in load_json(DATA / "archive" / "stats.json", {}).get("days", {}).values():
        kev_ids |= set((v.get("kev_added") or {}).get(date, []))
    kev = [by_id[c] for c in sorted(kev_ids) if c in by_id]

    # 우선순위 상승: 이번 수집에서 P1·P2로 올라간 예전 CVE (그날 공개분 제외)
    ups = [u for u in load_json(DATA / "cve" / "upgrades.json", {}).get(today_kst(), [])
           if u[0] in by_id and (by_id[u[0]].get("published") or "") < date]

    key = lambda r: (PRANK[r["priority"]], -(r.get("epss") or 0), -(r.get("cvss") or 0))
    must = sorted({r["id"]: r for r in [*kev, *(r for r in pub if r["priority"] == "P1")]}.values(), key=key)
    p2 = sorted((r for r in pub if r["priority"] == "P2"), key=key)
    up_rows = sorted((by_id[u[0]] for u in ups if u[0] not in {r["id"] for r in must}), key=key)
    candidates = (must + up_rows + p2)[:MAX_LIST]

    news = [n for n in load_json(DATA / "news" / "index.json", []) if (n.get("published") or "")[:10] == date]
    focus = {r["id"] for r in candidates}
    news.sort(key=lambda n: (not set(n.get("related_cve") or []) & focus, not n.get("related_cve")))
    news = [{k: n.get(k) for k in ("title", "title_ko", "summary_ko", "url", "source", "related_cve")} for n in news[:MAX_NEWS]]

    return {
        "date": date,
        "generated": utc_iso(),
        "counts": {"n": len(pub), **{p: prio.get(p, 0) for p in PRANK}, "kev": len(kev), "up": len(ups)},
        "vendors": dict(Counter(r["vendor"] for r in pub if r.get("vendor")).most_common(5)),
        "must": [_row(r) for r in must],
        "upgrades": [{**_row(by_id[u[0]]), "from": u[1]} for u in ups][:MAX_LIST],
        "p2": [_row(r) for r in p2[:MAX_LIST]],
        "news": news,
        "_candidates": [_row(r) for r in candidates],
    }


def main(date: str = None, no_ai: bool = False) -> dict:
    date = date or base_date()
    brief = build(date)
    cands = brief.pop("_candidates")
    path = OUT / f"{date}.json"
    old = load_json(path, {})

    if ai.enabled() and not no_ai and brief["counts"]["n"]:
        try:
            brief["ai"] = ai.summarize_daily({
                "date": date, "counts": brief["counts"], "top_vendors": brief["vendors"],
                "candidates": cands,
                "upgrades": [{"id": u["id"], "from": u["from"], "to": u["priority"]} for u in brief["upgrades"]],
                "news": [n.get("title_ko") or n["title"] for n in brief["news"]],
            })
        except Exception as e:
            print(f"[daily] AI 실패: {e}")
    if "ai" not in brief and old.get("ai"):
        brief["ai"] = old["ai"]  # AI 실패 시 이전 총평 유지

    save_json(path, brief, compact=False)
    index = [d for d in load_json(OUT / "index.json", []) if d["date"] != date]
    c = brief["counts"]
    index.append({"date": date, "headline": (brief.get("ai") or {}).get("headline", ""),
                  "n": c["n"], "p1": c["P1"], "p2": c["P2"], "kev": c["kev"], "up": c["up"]})
    index.sort(key=lambda d: d["date"], reverse=True)
    save_json(OUT / "index.json", index, compact=False)
    print(f"[daily] {date} n={c['n']} P1={c['P1']} P2={c['P2']} KEV={c['kev']} up={c['up']} ai={'ai' in brief}")
    return {"ok": True, "count": c["n"], "date": date}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--date")
    ap.add_argument("--no-ai", action="store_true")
    a = ap.parse_args()
    main(a.date, a.no_ai)
