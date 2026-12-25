import pytest

from nicymage.score import compute_risk_score


def findings(severity, count=1, fixed_version="1.0"):
    return [{"severity": severity, "fixed_version": fixed_version}] * count


@pytest.mark.parametrize(
    "severity, fixed, unfixed",
    [("HIGH", 20, 30), ("MEDIUM", 8, 12), ("LOW", 2, 3), ("UNKNOWN", 1, 2), ("NEGLIGIBLE", 1, 2), (None, 1, 2)],
)
def test_points_per_severity(severity, fixed, unfixed):
    assert compute_risk_score(findings(severity))["score"] == fixed
    assert compute_risk_score(findings(severity, fixed_version=None))["score"] == unfixed


def test_no_findings():
    assert compute_risk_score([]) == {"score": 0, "verdict": "LOW"}


@pytest.mark.parametrize("fixed_version", ["1.0", None])
def test_single_critical_is_high(fixed_version):
    assert compute_risk_score(findings("CRITICAL", fixed_version=fixed_version)) == {"score": 67, "verdict": "HIGH"}


def test_any_secret_is_high():
    secrets = [{"file": "app/config.env", "secret_type": "github-pat", "line": 2}]
    assert compute_risk_score([], secrets) == {"score": 67, "verdict": "HIGH"}
    assert compute_risk_score(findings("HIGH", 50), secrets) == {"score": 100, "verdict": "HIGH"}


def test_possible_secrets_do_not_change_the_score():
    secrets = [{"file": "usr/include/sqlite3ext.h", "secret_type": "generic-api-key", "line": 332, "possible": True}]
    assert compute_risk_score([], secrets) == {"score": 0, "verdict": "LOW"}


@pytest.mark.parametrize("severity", ["LOW", "UNKNOWN"])
def test_minor_findings_alone_stay_low(severity):
    assert compute_risk_score(findings(severity, 500)) == {"score": 33, "verdict": "LOW"}


def test_score_is_capped_at_100():
    assert compute_risk_score(findings("HIGH", 50)) == {"score": 100, "verdict": "HIGH"}


@pytest.mark.parametrize(
    "vulnerabilities, expected",
    [
        (findings("MEDIUM", 4) + findings("UNKNOWN", 1), {"score": 33, "verdict": "LOW"}),
        (findings("MEDIUM", 4) + findings("LOW", 1), {"score": 34, "verdict": "MEDIUM"}),
        (findings("HIGH", 3) + findings("LOW", 3), {"score": 66, "verdict": "MEDIUM"}),
        (findings("HIGH", 3) + findings("LOW", 3) + findings("UNKNOWN", 1), {"score": 67, "verdict": "HIGH"}),
    ],
)
def test_verdict_limits(vulnerabilities, expected):
    assert compute_risk_score(vulnerabilities) == expected
