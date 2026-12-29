"""Claude API 요약 (Actions Secret의 ANTHROPIC_API_KEY 사용). 키가 없으면 건너뜀."""
import json
import os
import re

import requests

from .common import utc_iso

API = "https://api.anthropic.com/v1/messages"
MODEL = os.environ.get("AI_MODEL", "claude-haiku-5-5")

CVE_TAGS = ["RCE", "PrivEsc", "AuthBypass", "InfoLeak", "DoS", "XSS", "SQLi", "SSRF",
            "PathTraversal", "Deserialization", "MemoryCorruption", "SupplyChain",
            "EdgeDevice", "Ransomware", "Cloud", "Endpoint", "WebApp", "OSS-Library"]
NEWS_TAGS = ["Vulnerability", "Exploit", "Ransomware", "APT", "DataBreach", "Phishing",
             "Malware", "SupplyChain", "AI-Security", "Cloud", "Policy", "Patch"]

CVE_SYSTEM = (
    "너는 보안 취약점 분석가다. 입력된 CVE 정보를 바탕으로 한국어로 답한다. "
    "반드시 JSON 하나만 출력: {\"summary_ko\": \"영향 대상·공격 방식·조치를 2~3문장\", \"tags\": [...]} "
    f"tags는 다음 중 최대 4개: {', '.join(CVE_TAGS)}. 입력에 없는 사실은 추측하지 않는다."
)
NEWS_SYSTEM = (
    "너는 보안 뉴스 큐레이터다. 기사 제목과 RSS 요약만 보고 한국어로 답한다. "
    "반드시 JSON 하나만 출력: {\"title_ko\": \"제목 번역\", \"summary_ko\": \"핵심 1~2문장, 원문 문장을 옮기지 말고 새로 쓸 것\", \"tags\": [...]} "
    f"tags는 다음 중 최대 3개: {', '.join(NEWS_TAGS)}."
)


def enabled() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))


def _ask_json(system: str, user: str, max_tokens: int = 500) -> dict:
    r = requests.post(
        API,
        headers={
            "x-api-key": os.environ["ANTHROPIC_API_KEY"],
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        },
        json={"model": MODEL, "max_tokens": max_tokens, "system": system,
              "messages": [{"role": "user", "content": user}]},
        timeout=60,
    )
    r.raise_for_status()
    text = "".join(b.get("text", "") for b in r.json().get("content", []) if b.get("type") == "text")
    m = re.search(r"\{.*\}", text, re.S)
    return json.loads(m.group(0)) if m else {}


def _stamp(d: dict) -> dict:
    return {**d, "model": MODEL, "generated_at": utc_iso()}


def summarize_cve(rec: dict) -> dict:
    payload = {k: rec.get(k) for k in ("id", "title", "description", "vendor", "product", "cwe", "scores")}
    out = _ask_json(CVE_SYSTEM, json.dumps(payload, ensure_ascii=False))
    return _stamp({
        "summary_ko": out.get("summary_ko", ""),
        "tags": [t for t in out.get("tags", []) if t in CVE_TAGS][:4],
    })


def summarize_news(title: str, snippet: str) -> dict:
    out = _ask_json(NEWS_SYSTEM, f"제목: {title}\nRSS 요약: {snippet}")
    return {
        "title_ko": out.get("title_ko"),
        "ai": _stamp({
            "summary_ko": out.get("summary_ko", ""),
            "tags": [t for t in out.get("tags", []) if t in NEWS_TAGS][:3],
        }),
    }


DAILY_SYSTEM = (
    "너는 보안 관제팀의 취약점 담당자다. 하루치 CVE·KEV·뉴스 목록을 보고 한국어로 일일 브리프를 쓴다. "
    "반드시 JSON 하나만 출력: {\"headline\": \"오늘의 핵심 한 줄(40자 이내)\", "
    "\"summary_ko\": \"오늘 무엇이 중요했는지 3문장 이내\", "
    "\"picks\": [{\"id\": \"CVE-...\", \"why\": \"왜 봐야 하는지 1문장\"}]} "
    "picks는 입력의 candidates에 있는 ID 중 최대 5개. 입력에 없는 사실은 쓰지 않는다. 숫자는 입력 값을 그대로 쓴다."
)


def summarize_daily(payload: dict) -> dict:
    out = _ask_json(DAILY_SYSTEM, json.dumps(payload, ensure_ascii=False), max_tokens=1200)
    ids = {c["id"] for c in payload.get("candidates", [])}
    picks = [{"id": p.get("id"), "why": p.get("why", "")} for p in out.get("picks", []) if p.get("id") in ids][:5]
    return _stamp({"headline": out.get("headline", ""), "summary_ko": out.get("summary_ko", ""), "picks": picks})
