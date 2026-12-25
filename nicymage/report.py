from .score import severity_rank
from .secrets import confirmed_secrets, possible_secrets

MAX_LISTED_FINDINGS = 20


def sort_by_severity(vulnerabilities: list) -> list:
    return sorted(vulnerabilities, key=severity_rank, reverse=True)


def format_finding(vuln: dict) -> str:
    severity = (vuln.get("severity") or "UNKNOWN").upper()
    fix = f"fixed in {vuln['fixed_version']}" if vuln.get("fixed_version") else "no fix"
    sources = ", ".join(vuln.get("sources") or [])
    return f"{severity:<10} {vuln.get('cve_id')}  {vuln.get('package')}  {fix}  [{sources}]"


def count_by_severity(vulnerabilities: list) -> dict:
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for vuln in vulnerabilities:
        severity = (vuln.get("severity") or "UNKNOWN").upper()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    return severity_counts


def _render_secret_list(title: str, secrets: list) -> None:
    print(f"{title}: {len(secrets)}")
    for secret in secrets[:MAX_LISTED_FINDINGS]:
        print(f"  {secret.get('secret_type')}  {secret.get('file')}:{secret.get('line')}")
    if len(secrets) > MAX_LISTED_FINDINGS:
        print(f"  ... and {len(secrets) - MAX_LISTED_FINDINGS} more")


def render_secrets(secrets: list, error: str = None) -> None:
    if error:
        print(f"Secrets: not scanned ({error})")
    else:
        _render_secret_list("Secrets", confirmed_secrets(secrets))
        possible = possible_secrets(secrets)
        if possible:
            _render_secret_list("Possible secrets (don't affect the verdict)", possible)
    print()


def render_report(
    metadata: dict, packages: list, vulnerabilities: list, risk: dict, secrets: list = (), secrets_error: str = None
) -> dict:
    severity_counts = count_by_severity(vulnerabilities)

    print(f"Image: {metadata.get('image')}")
    print(f"Digest: {metadata.get('digest')}")
    print()
    print(f"Packages: {len(packages)}")
    print()
    print("Vulnerabilities:")
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
        print(f"  {severity}: {severity_counts[severity]}")
    print()
    if vulnerabilities:
        print("Findings (found by):")
        for vuln in sort_by_severity(vulnerabilities)[:MAX_LISTED_FINDINGS]:
            print(f"  {format_finding(vuln)}")
        if len(vulnerabilities) > MAX_LISTED_FINDINGS:
            print(f"  ... and {len(vulnerabilities) - MAX_LISTED_FINDINGS} more")
        print()
    render_secrets(secrets, secrets_error)
    print(f"Score: {risk.get('score')} / 100")
    print(f"Verdict: {risk.get('verdict')}")

    return severity_counts
