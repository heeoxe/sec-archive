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
# 문체: 서술형(~다, ~니다) 대신 명사형 종결로 짧고 핵심만
STYLE = ("문체: 모든 문장을 명사형으로 끝낸다(예: '인증 우회 KEV 등재, 즉시 패치 필요', '공급망 공격 확산'). "
         "'~다', '~니다', '~음', '~함' 같은 서술형 종결 금지. 수식어를 줄이고 핵심 사실만. ")

NEWS_SYSTEM = (
    "너는 보안 뉴스 큐레이터다. 기사 제목과 RSS 요약만 보고 한국어로 답한다. "
    "반드시 JSON 하나만 출력: {\"title_ko\": \"제목 번역\", \"summary_ko\": \"핵심 1~2문장, 원문 문장을 옮기지 말고 새로 쓸 것\", \"tags\": [...]} "
    f"tags는 다음 중 최대 3개: {', '.join(NEWS_TAGS)}. " + STYLE
)


def enabled() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))


def _ask_json(system: str, user: str, max_tokens: int = 500) -> dict:
    return _parse_json(_ask(system, user, max_tokens))


def _parse_json(text: str) -> dict:
    """응답에서 JSON 객체 추출. 코드블록(```json)으로 감싸거나 앞뒤에 설명이 붙어도 처리. 실패하면 원문 일부와 함께 예외"""
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    for cand in (t, (re.search(r"\{.*\}", t, re.S) or [None])[0]):
        if cand:
            try:
                d = json.loads(cand)
                if isinstance(d, dict):
                    return d
            except ValueError:
                pass
    raise ValueError(f"JSON 아님: {text[:300]!r}")


def _ask(system: str, user: str, max_tokens: int) -> str:
    r = requests.post(
        API,
        headers={
            "x-api-key": os.environ["ANTHROPIC_API_KEY"],
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        },
        json={"model": MODEL, "max_tokens": max_tokens, "system": system,
              "messages": [{"role": "user", "content": user}]},
        timeout=180,
    )
    r.raise_for_status()
    j = r.json()
    text = "".join(b.get("text", "") for b in j.get("content", []) if b.get("type") == "text")
    if j.get("stop_reason") == "max_tokens":
        raise ValueError(f"응답이 max_tokens({max_tokens})에서 잘림: {text[-200:]!r}")
    return text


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
    "\"news_trend\": [\"주제: 구체 사례\", ...], "
    "\"picks\": [\"CVE-...\"]} "
    "news_trend는 news(그날 보안 기사 목록)를 주제별로 묶은 3~5개 항목. 각 항목은 '주제: 구체 사례' 형식으로, "
    "기사에 나온 실제 기관·기업명, 제품명, 위협 그룹·악성코드명, CVE, 피해 규모(건수 등)를 넣는다. "
    "'증가함', '지속됨' 같은 일반론만으로 끝내지 말 것. 기사 문장을 그대로 옮기지 말 것. "
    "picks는 candidates 중 가장 먼저 봐야 할 ID 최대 5개. "
    "입력에 없는 사실은 쓰지 않는다. 숫자는 입력 값을 그대로 쓴다. " + STYLE
)
NOTES_SYSTEM = (
    "너는 보안 관제팀의 취약점 담당자다. 입력된 CVE 목록 각각에 대해 한국어 한 줄 설명을 쓴다. "
    "반드시 JSON 하나만 출력: {\"notes\": [{\"id\": \"CVE-...\", \"why\": \"무엇이 위험하고 무엇을 확인해야 하는지 1문장(60자 안팎)\"}]} "
    "입력의 모든 ID에 하나씩 빠짐없이 작성. 입력에 없는 사실은 쓰지 않는다. " + STYLE
)
NOTES_BATCH = 15  # 한 번에 설명을 쓰는 CVE 수 (많으면 응답이 길어져 잘림)


def _lines(v) -> list:
    """news_trend: 배열이 정상. 문자열로 오면 줄·문장 단위로 나눔"""
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()][:5]
    return [x.strip() for x in re.split(r"\n+|(?<=[.。])\s+", str(v or "")) if x.strip()][:5]


def summarize_daily(payload: dict) -> dict:
    """총평(헤드라인·요약·뉴스 동향·picks) 1회 + CVE별 설명은 15건씩 나눠 호출 (응답 잘림 방지)"""
    text = _ask(DAILY_SYSTEM, json.dumps(payload, ensure_ascii=False), max_tokens=3000)
    out = _parse_json(text)
    if not out.get("headline"):  # 키가 한 단계 안에 들어간 경우 ({"brief": {...}})
        out = next((v for v in out.values() if isinstance(v, dict) and v.get("headline")), out)
    if not out.get("headline"):
        raise ValueError(f"headline 없음: {text[:300]!r}")
    cands = payload.get("candidates", [])
    ids = {c["id"] for c in cands}

    notes = {}
    for i in range(0, len(cands), NOTES_BATCH):
        batch = cands[i:i + NOTES_BATCH]
        try:
            res = _ask_json(NOTES_SYSTEM, json.dumps(batch, ensure_ascii=False), max_tokens=3000)
            for n in res.get("notes", []):
                if isinstance(n, dict) and n.get("id") in ids and n.get("why"):
                    notes[n["id"]] = n["why"]
        except Exception as e:  # 한 묶음이 실패해도 총평과 나머지 설명은 살림
            print(f"[daily] 설명 {i + 1}~{i + len(batch)} 실패: {e}")

    picks = [p.get("id") if isinstance(p, dict) else p for p in out.get("picks", [])]
    picks = [p for p in picks if p in ids][:5]
    return _stamp({"headline": out.get("headline", ""), "summary_ko": out.get("summary_ko", ""),
                   "news_trend": _lines(out.get("news_trend")) if payload.get("news") else [],
                   "picks": [{"id": p, "why": notes.get(p, "")} for p in picks],
                   "notes": [{"id": i, "why": w} for i, w in notes.items()]})
