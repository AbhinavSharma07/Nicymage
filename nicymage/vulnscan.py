import json
import subprocess

from .score import severity_rank

ALIAS_PREFIXES = ("CVE-", "GHSA-")


class TrivyError(Exception):
    pass


class GrypeError(Exception):
    pass


def _aliases(vulnerability_id: str, related_ids: list) -> list:
    if not (vulnerability_id or "").startswith(ALIAS_PREFIXES):
        return []
    return sorted({
        related_id for related_id in related_ids
        if related_id and related_id.startswith(ALIAS_PREFIXES) and related_id != vulnerability_id
    })


def _scan_with_trivy(image: str) -> list:
    try:
        result = subprocess.run(
            ["trivy", "image", image, "-f", "json"],
            capture_output=True,
            encoding="utf-8", errors="replace",
        )
    except FileNotFoundError:
        raise TrivyError("Trivy is not installed or not on PATH")

    if result.returncode != 0:
        raise TrivyError(f"trivy failed: {result.stderr.strip()}")

    data = json.loads(result.stdout)

    findings = []
    for target_result in data.get("Results", []) or []:
        for vuln in target_result.get("Vulnerabilities", []) or []:
            findings.append({
                "package": vuln.get("PkgName"),
                "cve_id": vuln.get("VulnerabilityID"),
                "aliases": _aliases(vuln.get("VulnerabilityID"), vuln.get("VendorIDs") or []),
                "severity": vuln.get("Severity"),
                "fixed_version": vuln.get("FixedVersion"),
            })
    return findings


def _scan_with_grype(image: str) -> list:
    try:
        result = subprocess.run(
            ["grype", image, "-o", "json"],
            capture_output=True,
            encoding="utf-8", errors="replace",
        )
    except FileNotFoundError:
        raise GrypeError("Grype is not installed or not on PATH")

    if result.returncode != 0:
        raise GrypeError(f"grype failed: {result.stderr.strip()}")

    data = json.loads(result.stdout)

    findings = []
    for match in data.get("matches", []) or []:
        vulnerability = match.get("vulnerability", {})
        artifact = match.get("artifact", {})
        fix = vulnerability.get("fix", {})
        fixed_versions = fix.get("versions") or []
        related_ids = [related.get("id") for related in match.get("relatedVulnerabilities") or []]
        findings.append({
            "package": artifact.get("name"),
            "cve_id": vulnerability.get("id"),
            "aliases": _aliases(vulnerability.get("id"), related_ids),
            "severity": (vulnerability.get("severity") or "UNKNOWN").upper(),
            "fixed_version": fixed_versions[0] if fix.get("state") == "fixed" and fixed_versions else None,
        })
    return findings


def _prefer_cve_id(finding: dict) -> dict:
    vulnerability_id = finding.get("cve_id")
    aliases = finding.get("aliases") or []
    cve_ids = [alias for alias in aliases if alias.startswith("CVE-")]
    if _has_cve_id(finding) or len(cve_ids) != 1:
        return dict(finding, aliases=aliases)
    return dict(finding, cve_id=cve_ids[0], aliases=_aliases(cve_ids[0], [vulnerability_id, *aliases]))


def _has_cve_id(finding: dict) -> bool:
    return (finding.get("cve_id") or "").startswith("CVE-")


def _is_same_vulnerability(existing: dict, finding: dict) -> bool:
    if existing["cve_id"] == finding["cve_id"]:
        return True
    if _has_cve_id(existing) and _has_cve_id(finding):
        return False
    return existing["cve_id"] in finding["aliases"] or finding["cve_id"] in existing["aliases"]


def _merge_into(existing: dict, finding: dict) -> None:
    existing["sources"] = existing["sources"] + [s for s in finding["sources"] if s not in existing["sources"]]
    existing["aliases"] = _aliases(existing["cve_id"], existing["aliases"] + finding["aliases"])
    if severity_rank(finding) > severity_rank(existing):
        existing["severity"] = finding.get("severity")
    existing["fixed_version"] = existing.get("fixed_version") or finding.get("fixed_version")


def _merge_findings(trivy_findings: list, grype_findings: list) -> list:
    findings = [dict(_prefer_cve_id(finding), sources=["trivy"]) for finding in trivy_findings]
    findings += [dict(_prefer_cve_id(finding), sources=["grype"]) for finding in grype_findings]
    findings.sort(key=_has_cve_id, reverse=True)

    by_package = {}
    for finding in findings:
        merged = by_package.setdefault(finding.get("package"), [])
        matches = [existing for existing in merged if _is_same_vulnerability(existing, finding)]
        for existing in matches:
            _merge_into(existing, finding)
        if not matches:
            merged.append(finding)

    return [finding for merged in by_package.values() for finding in merged]


def scan_vulnerabilities(image: str) -> list:
    trivy_findings = _scan_with_trivy(image)
    grype_findings = _scan_with_grype(image)
    return _merge_findings(trivy_findings, grype_findings)
