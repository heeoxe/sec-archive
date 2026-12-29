"""일일 브리프: 공개일(UTC) 하루 단위로 핵심 숫자·중요 CVE·관련 뉴스 + AI 총평.

data/daily/
  YYYY-MM-DD.json   그날 브리프 (같은 날 다시 수집하면 덮어씀)
  index.json        [{date, headline, n, p1, p2, kev, up}] 최신순 — 화면의 날짜 이동용

기준일: 수집 시각(UTC)에서 12시간을 뺀 날짜. 07:00 KST(22:00 UTC) 수집이면 그날 UTC 날짜,
수집이 늦어져 UTC 자정을 넘겨도 전날을 기준일로 잡는다.
python -m collector.build_daily [--date YYYY-MM-DD] [--no-ai]
"""
import argparse
import re
from collections import Counter
from datetime import datetime, timedelta, timezone

from . import ai
from .common import DATA, load_daily, load_json, save_json, utc_iso

OUT = DATA / "daily"
PRANK = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
MAX_LIST = 15   # 우선순위 상승·P2 각각 저장하는 최대 수 (P1·KEV는 전부)
MAX_NEWS = 10
MAX_LATE = 10   # 예전 CVE 신규 수집 중 AI 설명을 붙이는 수
MAX_NEWS_AI = 60  # 뉴스 동향 요약에 넣는 그날 기사 제목 수
GENERIC = {"inc", "inc.", "ltd", "ltd.", "llc", "corp", "corporation", "co.", "the", "project",
           "software", "systems", "networks", "foundation", "technologies", "group", "n/a"}
# 기사에 너무 자주 나와 이름만으로는 관련성을 판단할 수 없는 벤더·제품 → CVE ID나 더 구체적인 제품명으로만 연결
BROAD = {"microsoft", "google", "apple", "linux", "red hat", "oracle", "ibm", "meta", "amazon",
         "windows", "android", "macos", "ios", "kernel", "linux kernel"}


def base_date() -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=12)).date().isoformat()


def _row(r: dict) -> dict:
    return {k: r.get(k) for k in ("id", "title", "vendor", "product", "priority", "cvss", "epss", "kev")}


VULN_CUE = re.compile(r"flaw|vulnerab|exploit|zero-day|0-day|patch|cve-|rce|bug|취약점|패치|악용|제로데이", re.I)


def _keywords(r: dict) -> tuple:
    """(제품명 단어, 벤더명 단어) — 일반 단어·짧은 단어·너무 흔한 이름 제외"""
    def words(v):
        v = (v or "").strip().lower()
        out = set()
        if len(v) >= 4 and v not in GENERIC | BROAD:
            out.add(v)
        first = v.split(" ")[0] if v else ""
        if len(first) >= 4 and first not in GENERIC | BROAD and v not in BROAD:
            out.add(first)
        return out
    return words(r.get("product")), words(r.get("vendor"))


def _hit(word: str, text: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", text) is not None


def _related(n: dict, cands: list) -> bool:
    """중요 CVE의 ID를 언급했거나, 제품명이 제목에 있거나, 벤더명 + 취약점 관련 단어가 함께 있는 기사.
    벤더명만으로는 'Quantum'(post-quantum) 같은 일반 단어와 섞이므로 취약점 단어를 함께 요구"""
    if set(n.get("related_cve") or []) & {r["id"] for r in cands}:
        return True
    title = f"{n.get('title') or ''} {n.get('title_ko') or ''}".lower()
    cue = VULN_CUE.search(title) is not None
    for r in cands:
        prod, vend = _keywords(r)
        if any(_hit(k, title) for k in prod) or (cue and any(_hit(k, title) for k in vend)):
            return True
    return False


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

    # 예전 CVE 격상: 이 브리프를 만드는 수집(기준일 다음 날 KST 아침)에서 P1·P2로 올라간 예전 CVE (그날 공개분 제외)
    run_day = (datetime.fromisoformat(date) + timedelta(days=1)).date().isoformat()
    ups = [u for u in load_json(DATA / "cve" / "upgrades.json", {}).get(run_day, [])
           if u[0] in by_id and (by_id[u[0]].get("published") or "") < date]
    # 뒤늦게 처음 수집된 예전 CVE 중 P1·P2 (예: CISA가 2024년 CVE를 재분석해 KEV·SSVC를 붙여서 이번에 처음 들어온 경우)
    # 이전 레코드가 없어 '상승'으로는 잡히지 않으므로, 이 수집일에 처음 들어온 레코드에서 따로 찾음
    # → 그날 소식이 아니라 '예전 CVE 신규 수집'으로 따로 묶음 (주요 CVE 본목록·P1/P2 수에는 넣지 않음)
    seen_up = {u[0] for u in ups}
    late_ids = [r["id"] for r in load_daily("cve", run_day)
                if r.get("first_seen") == run_day and (r.get("computed") or {}).get("priority") in ("P1", "P2")
                and r["id"] in by_id and r["id"] not in seen_up and (r.get("published") or "") < date]

    key = lambda r: (PRANK[r["priority"]], -(r.get("epss") or 0), -(r.get("cvss") or 0))
    must = sorted({r["id"]: r for r in [*kev, *(r for r in pub if r["priority"] == "P1")]}.values(), key=key)
    p2 = sorted((r for r in pub if r["priority"] == "P2"), key=key)
    up_from = {u[0]: u[1] for u in ups}
    must_ids = {r["id"] for r in must}
    up_rows = sorted((by_id[u[0]] for u in ups if u[0] not in must_ids), key=key)
    late = sorted((by_id[c] for c in late_ids if c not in must_ids), key=key)
    # 주요 CVE 기준 P1·P2 수 (그날 공개분 + 그날 KEV 등재 + 예전 CVE 격상, 화면 상한과 무관하게 전체)
    imp = {r["id"]: r["priority"] for r in [*must, *up_rows, *p2]}
    # AI 설명 대상 = 화면의 주요 CVE 전체 + 예전 CVE 신규 수집 일부
    candidates = must + up_rows[:MAX_LIST] + p2[:MAX_LIST] + late[:MAX_LATE]

    all_news = [n for n in load_json(DATA / "news" / "index.json", []) if (n.get("published") or "")[:10] == date]
    related = [n for n in all_news if _related(n, candidates[:len(candidates) - min(len(late), MAX_LATE)] or candidates)]
    related.sort(key=lambda n: not n.get("related_cve"))
    news = [{k: n.get(k) for k in ("title", "title_ko", "summary_ko", "url", "source", "related_cve")} for n in related[:MAX_NEWS]]

    return {
        "date": date,
        "generated": utc_iso(),
        "counts": {"n": len(pub), **{p: prio.get(p, 0) for p in PRANK}, "kev": len(kev), "up": len(ups), "late": len(late),
                   "imp_P1": sum(v == "P1" for v in imp.values()), "imp_P2": sum(v == "P2" for v in imp.values())},
        "vendors": dict(Counter(r["vendor"] for r in pub if r.get("vendor")).most_common(5)),
        "must": [_row(r) for r in must],
        "upgrades": [{**_row(r), "from": up_from[r["id"]], "published": r.get("published")} for r in up_rows[:MAX_LIST]],
        "p2": [_row(r) for r in p2[:MAX_LIST]],
        "late": [{**_row(r), "published": r.get("published")} for r in late[:MAX_LIST]],
        "news": news,
        "news_total": len(all_news),
        "_candidates": [_row(r) for r in candidates],
        # 뉴스 동향용: 제목 + 요약 앞부분 + 출처 (구체적인 기관·제품명이 요약에 들어 있는 경우가 많음)
        "_news_titles": [{"title": n.get("title_ko") or n["title"], "summary": (n.get("summary_ko") or "")[:160],
                          "source": n.get("source"), "cve": n.get("related_cve") or []} for n in all_news[:MAX_NEWS_AI]],
    }


def main(date: str = None, no_ai: bool = False) -> dict:
    """기준일 브리프 생성. 날짜를 지정하지 않으면 전날 브리프도 숫자·목록을 다시 계산
    (전날 마지막 몇 시간(UTC) 공개분은 이번 수집에서 들어오므로). 전날 AI 총평은 그대로 유지"""
    if date is None:
        prev = (datetime.fromisoformat(base_date()) - timedelta(days=1)).date().isoformat()
        if (OUT / f"{prev}.json").exists():
            build_one(prev, no_ai=True)
        return build_one(base_date(), no_ai)
    return build_one(date, no_ai)


def build_one(date: str, no_ai: bool = False) -> dict:
    brief = build(date)
    cands = brief.pop("_candidates")
    titles = brief.pop("_news_titles")
    path = OUT / f"{date}.json"
    old = load_json(path, {})

    if ai.enabled() and not no_ai and brief["counts"]["n"]:
        try:
            brief["ai"] = ai.summarize_daily({
                "date": date, "counts": brief["counts"], "top_vendors": brief["vendors"],
                "candidates": cands,
                "upgrades": [{"id": u["id"], "from": u["from"], "to": u["priority"]} for u in brief["upgrades"]],
                "news": titles,
            })
        except Exception as e:
            print(f"[daily] AI 실패: {e}")
            brief["ai_error"] = f"{utc_iso()} {type(e).__name__}: {e}"[:400]  # 화면엔 안 씀, 원인 확인용
    if "ai" not in brief and (old.get("ai") or {}).get("headline"):
        brief["ai"] = old["ai"]  # AI 실패 시 이전 총평 유지

    save_json(path, brief, compact=False)
    index = [d for d in load_json(OUT / "index.json", []) if d["date"] != date]
    c = brief["counts"]
    index.append({"date": date, "headline": (brief.get("ai") or {}).get("headline", ""),
                  "n": c["n"], "p1": c["imp_P1"], "p2": c["imp_P2"], "kev": c["kev"], "up": c["up"]})
    index.sort(key=lambda d: d["date"], reverse=True)
    save_json(OUT / "index.json", index, compact=False)
    print(f"[daily] {date} n={c['n']} P1={c['P1']} P2={c['P2']} KEV={c['kev']} up={c['up']} ai={'ai' in brief}")
    out = {"ok": True, "count": c["n"], "date": date}
    if brief.get("ai_error"):
        out["ai_error"] = brief["ai_error"]
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--date")
    ap.add_argument("--no-ai", action="store_true")
    a = ap.parse_args()
    main(a.date, a.no_ai)
