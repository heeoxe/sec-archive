"""자체 우선순위 로직. 임계값은 운영하면서 조정.

P1: 실제 악용 확인 (KEV 등재 또는 SSVC exploitation=active)
P2: 악용 가능성 높음 (EPSS>=0.1, PoC+CVSS>=7, CVSS>=9+자동화 가능)
P3: CVSS>=7
P4: 그 외
"""

EPSS_P2 = 0.1


def compute(rec: dict) -> dict:
    s = rec.get("scores", {})
    ssvc = s.get("ssvc") or {}
    cvss = s.get("cvss") or 0
    epss = s.get("epss") or 0
    expl = ssvc.get("exploitation")

    reasons = []
    if s.get("kev"):
        reasons.append("KEV")
    if expl == "active":
        reasons.append("SSVC active")
    if reasons:
        return {"priority": "P1", "priority_reason": " + ".join(reasons)}

    if epss >= EPSS_P2:
        reasons.append(f"EPSS {epss:.2f}")
    if expl == "poc" and cvss >= 7:
        reasons.append("PoC + CVSS≥7")
    if cvss >= 9 and ssvc.get("automatable") == "yes":
        reasons.append("CVSS≥9 + automatable")
    if reasons:
        return {"priority": "P2", "priority_reason": " + ".join(reasons)}

    if cvss >= 7:
        return {"priority": "P3", "priority_reason": f"CVSS {cvss}"}
    return {"priority": "P4", "priority_reason": "-"}
