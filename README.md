# sec-archive

매일 07:00 KST에 CVE(NVD·CISA KEV·Vulnrichment·GitHub Advisory + EPSS)와 보안 뉴스(RSS)를 수집해 `data/`에 누적합니다.

## 구조
```
collector/            수집기 (python -m collector.collect_cve / collect_news)
  sources/            출처별 fetch → {cve_id: 부분 레코드}
  priority.py         자체 우선순위(P1~P4) 로직
  ai.py               Claude 요약 (P1/P2 CVE, 신규 뉴스)
config/news_sources.json   RSS 목록
data/
  meta.json           마지막 실행, 출처별 성공/실패
  cve/index.json      최근 30일 목록(화면용)
  cve/YYYY/MM/DATE.json  그날 신규/변경 레코드 전체
  cve/seen.json       {id: {f: first_seen, u: last_updated}} — 이전 레코드 위치
  news/...            동일 구조 (본문 미저장)
  archive/            Archive 화면용 집계 (수집 후 자동 생성)
    manifest.json     데이터가 있는 날짜 목록
    stats.json        날짜별 집계 (우선순위·KEV·벤더·CWE·뉴스)
    history/NN.json   CVE별 저장 날짜 (CVE 번호 끝 두 자리로 분할)
content/
  projects.json       Projects 페이지
  notes/index.json    CVE 분석 노트 목록 (수동 관리)
  notes/CVE-*.md      노트 본문 — _template.md 복사해서 작성
```

## CVE 분석 노트 추가
1. `content/notes/_template.md`를 `content/notes/CVE-YYYY-NNNNN.md`로 복사해 작성
2. `content/notes/index.json`에 `{ "id", "title", "date", "status": "Draft|Published", "tags" }` 추가
3. 노트가 있는 CVE는 상세 드로어에 "분석 노트" 링크가 자동으로 붙음

## Secrets
| 이름 | 필수 | 용도 |
|---|---|---|
| `NVD_API_KEY` | 권장 | NVD rate limit 완화 |
| `ANTHROPIC_API_KEY` | 선택 | 없으면 AI 요약 생략 |

`GITHUB_TOKEN`은 Actions 기본 토큰 사용. 모델은 `AI_MODEL` 환경변수로 변경.

## 로컬 실행
```
pip install -r requirements.txt
python -m collector.collect_cve --lookback-days 2 --no-ai
python -m collector.collect_news --no-ai
python -m collector.build_archive --full   # 집계 전체 재생성
```

EPSS는 매주 월요일 수집 때 30일 목록 전체를 다시 조회합니다 (`--refresh-epss`로 수동 실행).
