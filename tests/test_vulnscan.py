import pytest

from nicymage import vulnscan


def finding(severity, fixed_version=None, cve_id="CVE-1"):
    return {"package": "openssl", "cve_id": cve_id, "severity": severity, "fixed_version": fixed_version}


def test_scan_parses_and_merges_both_scanners(tools):
    assert vulnscan.scan_vulnerabilities("nginx:latest") == [
        {
            "package": "openssl",
            "cve_id": "CVE-2024-0001",
            "severity": "CRITICAL",
            "fixed_version": "3.0.1",
            "sources": ["trivy", "grype"],
        },
        {
            "package": "zlib",
            "cve_id": "CVE-2024-0002",
            "severity": "LOW",
            "fixed_version": "1.3",
            "sources": ["trivy"],
        },
        {
            "package": "cafč-lib",
            "cve_id": "CVE-2024-0003",
            "severity": "MEDIUM",
            "fixed_version": None,
            "sources": ["grype"],
        },
    ]


def test_merge_keeps_trivy_severity_and_fix_when_grype_is_lower():
    merged = vulnscan._merge_findings([finding("CRITICAL", "1")], [finding("LOW", "2")])
    assert [(f["severity"], f["fixed_version"]) for f in merged] == [("CRITICAL", "1")]


def test_merge_keeps_different_cves_apart():
    assert len(vulnscan._merge_findings([finding("LOW")], [finding("LOW", cve_id="CVE-2")])) == 2


@pytest.mark.parametrize("tool, error", [("trivy", vulnscan.TrivyError), ("grype", vulnscan.GrypeError)])
def test_missing_scanner(tools, tool, error):
    tools[tool] = None
    with pytest.raises(error, match="not installed"):
        vulnscan.scan_vulnerabilities("nginx:latest")


@pytest.mark.parametrize("tool, error", [("trivy", vulnscan.TrivyError), ("grype", vulnscan.GrypeError)])
def test_failing_scanner(tools, tool, error):
    tools[tool] = RuntimeError("boom")
    with pytest.raises(error, match="boom"):
        vulnscan.scan_vulnerabilities("nginx:latest")
