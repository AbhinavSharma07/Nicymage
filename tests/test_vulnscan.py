import json

import pytest

from nicymage import vulnscan
from nicymage.score import compute_risk_score


def finding(severity, fixed_version=None, cve_id="CVE-1", aliases=(), package="openssl"):
    return {
        "package": package,
        "cve_id": cve_id,
        "aliases": list(aliases),
        "severity": severity,
        "fixed_version": fixed_version,
    }


def merged_ids(trivy_findings, grype_findings):
    merged = vulnscan._merge_findings(trivy_findings, grype_findings)
    return [(f["cve_id"], f["aliases"], f["severity"], f["sources"]) for f in merged]


def test_scan_parses_and_merges_both_scanners(tools):
    assert vulnscan.scan_vulnerabilities("nginx:latest") == [
        {
            "package": "openssl",
            "cve_id": "CVE-2024-0001",
            "aliases": [],
            "severity": "CRITICAL",
            "fixed_version": "3.0.1",
            "sources": ["trivy", "grype"],
        },
        {
            "package": "zlib",
            "cve_id": "CVE-2024-0002",
            "aliases": [],
            "severity": "LOW",
            "fixed_version": "1.3",
            "sources": ["trivy"],
        },
        {
            "package": "cafč-lib",
            "cve_id": "CVE-2024-0003",
            "aliases": [],
            "severity": "MEDIUM",
            "fixed_version": None,
            "sources": ["grype"],
        },
    ]


@pytest.mark.parametrize(
    "vulnerability_id, related_ids, aliases",
    [
        ("CVE-1", ["GHSA-a"], ["GHSA-a"]),
        ("GHSA-a", ["CVE-2", "CVE-1", "CVE-1"], ["CVE-1", "CVE-2"]),
        ("CVE-1", ["CVE-1", "RHSA-1", "DSA-1"], []),
        ("RHSA-1", ["CVE-1", "CVE-2"], []),
        ("CVE-1", None, []),
    ],
)
def test_both_scanners_read_related_ids(tools, vulnerability_id, related_ids, aliases):
    tools["trivy"] = json.dumps(
        {"Results": [{"Vulnerabilities": [{"VulnerabilityID": vulnerability_id, "VendorIDs": related_ids}]}]}
    ).encode()
    related = related_ids and [{"id": related_id} for related_id in related_ids]
    tools["grype"] = json.dumps(
        {"matches": [{"vulnerability": {"id": vulnerability_id}, "relatedVulnerabilities": related}]}
    ).encode()

    assert vulnscan._scan_with_trivy("x")[0]["aliases"] == aliases
    assert vulnscan._scan_with_grype("x")[0]["aliases"] == aliases


def test_merge_keeps_trivy_severity_and_fix_when_grype_is_lower():
    merged = vulnscan._merge_findings([finding("CRITICAL", "1")], [finding("LOW", "2")])
    assert [(f["severity"], f["fixed_version"]) for f in merged] == [("CRITICAL", "1")]


def test_merge_keeps_different_cves_apart():
    assert len(vulnscan._merge_findings([finding("LOW")], [finding("LOW", cve_id="CVE-2")])) == 2


def test_cve_and_ghsa_for_the_same_vulnerability_count_once():
    trivy = [finding("HIGH", "4.17.21", "CVE-1")]
    grype = [finding("HIGH", "4.17.21", "GHSA-a", ["CVE-1"])]
    merged = vulnscan._merge_findings(trivy, grype)
    assert merged_ids(trivy, grype) == [("CVE-1", ["GHSA-a"], "HIGH", ["trivy", "grype"])]
    assert compute_risk_score(merged)["score"] == 20


def test_ghsa_matches_when_only_trivy_knows_both_ids():
    trivy = [finding("LOW", cve_id="CVE-1", aliases=["GHSA-a"])]
    grype = [finding("CRITICAL", cve_id="GHSA-a")]
    assert merged_ids(trivy, grype) == [("CVE-1", ["GHSA-a"], "CRITICAL", ["trivy", "grype"])]


def test_cve_id_is_preferred_when_only_one_scanner_reports_it():
    grype = [finding("LOW", cve_id="GHSA-a", aliases=["CVE-1"])]
    assert merged_ids([], grype) == [("CVE-1", ["GHSA-a"], "LOW", ["grype"])]


def test_ghsa_without_cve_is_kept():
    assert merged_ids([finding("LOW", cve_id="GHSA-a")], []) == [("GHSA-a", [], "LOW", ["trivy"])]


@pytest.mark.parametrize("ghsa_first", [True, False])
def test_different_cves_sharing_a_ghsa_stay_separate(ghsa_first):
    cves = [finding("LOW", cve_id="CVE-1", aliases=["GHSA-a"]), finding("LOW", cve_id="CVE-2", aliases=["GHSA-a"])]
    ghsa = [finding("HIGH", cve_id="GHSA-a", aliases=["CVE-1", "CVE-2"])]
    merged = merged_ids(ghsa, cves) if ghsa_first else merged_ids(cves, ghsa)
    assert [(cve_id, severity) for cve_id, _, severity, _ in merged] == [("CVE-1", "HIGH"), ("CVE-2", "HIGH")]


def test_same_vulnerability_in_different_packages_stays_separate():
    trivy = [finding("LOW", package="lodash")]
    grype = [finding("LOW", cve_id="GHSA-a", aliases=["CVE-1"], package="lodash-es")]
    assert len(vulnscan._merge_findings(trivy, grype)) == 2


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
