"""RSS 뉴스 수집 → 중복 제거(URL 해시) → CVE 연결 → AI 번역/요약 → 저장.

본문은 저장하지 않음. RSS 요약은 AI 입력으로만 쓰고 버림.
python -m collector.collect_news [--no-ai]
"""
import argparse
import re
from datetime import datetime, timezone
from html import unescape

import feedparser

from . import ai, build_archive, build_daily
from .common import (DATA, INDEX_DAYS, ROOT, daily_path, days_ago_kst, http_get, load_json,
                     save_json, sha1, today_kst, update_meta)

FEEDS = ROOT / "config" / "news_sources.json"
SEEN = DATA / "news" / "seen.json"   # {id: collected_date}
INDEX = DATA / "news" / "index.json"
SEEN_KEEP_DAYS = 90
MAX_AI = 60
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
TAG_RE = re.compile(r"<[^>]+>")


def _published(e):
    t = e.get("published_parsed") or e.get("updated_parsed")
    return datetime(*t[:6], tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-ai", action="store_true")
    args = ap.parse_args()

    today = today_kst()
    seen = load_json(SEEN, {})
    status, new = {}, []

    for feed in load_json(FEEDS, []):
        key = f"news:{feed['name']}"
        try:
            parsed = feedparser.parse(http_get(feed["url"]).content)
            cnt = 0
            for e in parsed.entries[: feed.get("max", 30)]:
                url = (e.get("link") or "").strip()
                if not url:
                    continue
                nid = sha1(url)
                if nid in seen or any(n["id"] == nid for n in new):
                    continue
                title = unescape(e.get("title", "")).strip()
                snippet = TAG_RE.sub(" ", unescape(e.get("summary", "")))
                snippet = re.sub(r"\s+", " ", snippet).strip()[:600]
                new.append({
                    "id": nid, "url": url, "source": feed["name"], "title": title,
                    "title_ko": title if feed.get("lang") == "ko" else None,  # 국내 기사는 번역 불필요
                    "published": _published(e), "collected": today,
                    "related_cve": sorted({c.upper() for c in CVE_RE.findall(f"{title} {snippet}")}),
                    "_snippet": snippet,
                })
                cnt += 1
            status[key] = {"ok": True, "count": cnt}
        except Exception as ex:
            status[key] = {"ok": False, "error": f"{type(ex).__name__}: {ex}"[:200]}
        print(f"[{key}] {status[key]}")

    if ai.enabled() and not args.no_ai:
        done = 0
        for n in new[:MAX_AI]:
            try:
                res = ai.summarize_news(n["title"], n["_snippet"])
                if n["title_ko"]:  # 국내 기사는 원제목 유지, 요약·태그만 사용
                    res.pop("title_ko", None)
                n.update(res)
                done += 1
            except Exception as ex:
                print(f"[ai] {n['url']} 실패: {ex}")
        status["ai_news"] = {"ok": True, "count": done}

    for n in new:
        n.pop("_snippet", None)

    dpath = daily_path("news", today)
    daily = {n["id"]: n for n in load_json(dpath, [])}
    daily.update({n["id"]: n for n in new})
    if daily:
        save_json(dpath, sorted(daily.values(), key=lambda n: n.get("published") or "", reverse=True))

    keep_from = days_ago_kst(SEEN_KEEP_DAYS)
    seen = {k: v for k, v in seen.items() if v >= keep_from}
    seen.update({n["id"]: today for n in new})
    save_json(SEEN, seen)

    cutoff = days_ago_kst(INDEX_DAYS)
    index = {n["id"]: n for n in load_json(INDEX, [])}
    for n in new:
        index[n["id"]] = {
            "id": n["id"], "url": n["url"], "source": n["source"], "title": n["title"],
            "title_ko": n.get("title_ko"), "published": n["published"], "collected": n["collected"],
            "related_cve": n["related_cve"], "tags": (n.get("ai") or {}).get("tags", []),
            "summary_ko": (n.get("ai") or {}).get("summary_ko"),
        }
    rows = [n for n in index.values() if n["collected"] >= cutoff]
    rows.sort(key=lambda n: n.get("published") or "", reverse=True)
    save_json(INDEX, rows)

    status["news_new"] = {"ok": True, "count": len(new)}
    try:
        status["archive"] = build_archive.main()
    except Exception as ex:
        status["archive"] = {"ok": False, "error": f"{type(ex).__name__}: {ex}"[:200]}
    try:  # 뉴스까지 모인 뒤에 일일 브리프 생성 (CVE 수집은 앞 단계에서 끝남)
        status["daily"] = build_daily.main(no_ai=args.no_ai)
    except Exception as ex:
        status["daily"] = {"ok": False, "error": f"{type(ex).__name__}: {ex}"[:200]}
    update_meta(status)
    print(f"new={len(new)} index={len(rows)}")


if __name__ == "__main__":
    main()
