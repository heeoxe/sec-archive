"""CISA Vulnrichment: since 이후 커밋에서 변경된 CVE 파일만 읽어 SSVC/ADP 정보 추출."""
from concurrent.futures import ThreadPoolExecutor

from ..common import gh_headers, http_get, pick_affected

REPO = "cisagov/vulnrichment"
API = f"https://api.github.com/repos/{REPO}"
MAX_COMMITS = 600
MAX_FILES = 6000
WORKERS = 16
LAST = {"truncated": False, "files": 0}  # 직전 실행에서 상한에 걸렸는지 (meta.json에 기록)


def _changed_paths(since_iso: str) -> list:
    commits, url, params = [], f"{API}/commits", {"since": since_iso, "per_page": 100}
    while url and len(commits) <= MAX_COMMITS:
        r = http_get(url, params=params, headers=gh_headers())
        commits += r.json()
        url, params = r.links.get("next", {}).get("url"), None
    paths = set()
    for c in commits[:MAX_COMMITS]:
        detail = http_get(f"{API}/commits/{c['sha']}", headers=gh_headers()).json()
        for f in detail.get("files", []):
            fn = f.get("filename", "")
            if fn.endswith(".json") and "/CVE-" in fn and f.get("status") != "removed":
                paths.add(fn)
    LAST["truncated"] = len(commits) > MAX_COMMITS or len(paths) > MAX_FILES
    LAST["files"] = len(paths)
    return sorted(paths)[:MAX_FILES]


def _parse(j: dict):
    cid = j["cveMetadata"]["cveId"]
    containers = j.get("containers", {})
    cna = containers.get("cna", {})
    ssvc, kev, score, vec = {}, False, None, None

    def take_cvss(metrics):
        nonlocal score, vec
        for m in metrics or []:
            for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
                if score is None and k in m:
                    score, vec = m[k].get("baseScore"), m[k].get("vectorString")

    for adp in containers.get("adp", []):
        if adp.get("providerMetadata", {}).get("shortName") != "CISA-ADP":
            continue
        for m in adp.get("metrics", []):
            other = m.get("other", {})
            if other.get("type") == "ssvc":
                for opt in other.get("content", {}).get("options", []):
                    for k, v in opt.items():
                        ssvc[k.lower().replace(" ", "_")] = str(v).lower()
            elif other.get("type") == "kev":
                kev = True
        take_cvss(adp.get("metrics"))
    take_cvss(cna.get("metrics"))

    affected = pick_affected(cna)
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), None)
    cwes = sorted({
        d["cweId"]
        for p in cna.get("problemTypes", [])
        for d in p.get("descriptions", [])
        if d.get("cweId")
    })
    scores = {"cvss": score, "cvss_vector": vec}
    if ssvc:
        scores["ssvc"] = ssvc
    if kev:
        scores["kev"] = True
    return cid, {
        "title": cna.get("title"),
        "description": desc,
        "vendor": affected.get("vendor"),
        "product": affected.get("product"),
        "published": (j["cveMetadata"].get("datePublished") or "")[:10],
        "cwe": cwes,
        "scores": scores,
    }


def fetch(since_iso: str) -> dict:
    branch = http_get(API, headers=gh_headers()).json().get("default_branch", "develop")
    def one(path):
        return _parse(http_get(f"https://raw.githubusercontent.com/{REPO}/{branch}/{path}").json())

    out = {}
    with ThreadPoolExecutor(WORKERS) as ex:  # 파일 수천 개를 순차로 받으면 30분 제한에 걸림
        for cid, rec in ex.map(one, _changed_paths(since_iso)):
            out[cid] = rec
    return out
