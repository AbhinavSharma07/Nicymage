from .secrets import confirmed_secrets

SEVERITY_WEIGHTS = {
    "CRITICAL": 40,
    "HIGH": 20,
    "MEDIUM": 8,
    "LOW": 2,
    "UNKNOWN": 1,
}

NO_FIX_MULTIPLIER = 1.5

HIGH_THRESHOLD = 67
MEDIUM_THRESHOLD = 34
MINOR_SEVERITY_CAP = MEDIUM_THRESHOLD - 1


def severity_rank(vuln: dict) -> int:
    return SEVERITY_WEIGHTS.get((vuln.get("severity") or "UNKNOWN").upper(), 0)


def compute_risk_score(vulnerabilities: list, secrets: list = ()) -> dict:
    major = 0.0
    minor = 0.0
    has_critical = False
    for vuln in vulnerabilities:
        severity = (vuln.get("severity") or "UNKNOWN").upper()
        weight = SEVERITY_WEIGHTS.get(severity, SEVERITY_WEIGHTS["UNKNOWN"])
        if not vuln.get("fixed_version"):
            weight *= NO_FIX_MULTIPLIER
        if severity in ("CRITICAL", "HIGH", "MEDIUM"):
            major += weight
        else:
            minor += weight
        has_critical = has_critical or severity == "CRITICAL"

    score = min(round(major + min(minor, MINOR_SEVERITY_CAP)), 100)
    if has_critical or confirmed_secrets(secrets):
        score = max(score, HIGH_THRESHOLD)

    if score >= HIGH_THRESHOLD:
        verdict = "HIGH"
    elif score >= MEDIUM_THRESHOLD:
        verdict = "MEDIUM"
    else:
        verdict = "LOW"

    return {"score": score, "verdict": verdict}
