import io
import json

import pytest

from nicymage import ai, cli, history, report


@pytest.fixture(autouse=True)
def analysis(monkeypatch):
    monkeypatch.setattr(ai, "generate_analysis", lambda vulnerabilities, risk, secrets: "patch openssl")


def test_high_verdict_exits_2_and_is_recorded(tools, capsys):
    assert cli.main(["scan", "nginx:latest"]) == 2
    output = capsys.readouterr().out
    assert "Digest: sha256:digest" in output
    assert "CRITICAL: 1" in output
    assert "Verdict: HIGH" in output
    assert "CRITICAL   CVE-2024-0001  openssl  fixed in 3.0.1  [trivy, grype]" in output
    assert "LOW        CVE-2024-0002  zlib  fixed in 1.3  [trivy]" in output
    assert "no fix  [grype]" in output
    assert output.index("CVE-2024-0001") < output.index("CVE-2024-0003") < output.index("CVE-2024-0002")
    assert "patch openssl" in output

    assert cli.main(["history", "nginx:latest"]) == 0
    assert "verdict=HIGH" in capsys.readouterr().out


def test_clean_image_exits_0(tools, capsys):
    tools["trivy"] = json.dumps({"Results": None}).encode()
    tools["grype"] = json.dumps({"matches": []}).encode()
    assert cli.main(["scan", "nginx:latest"]) == 0
    output = capsys.readouterr().out
    assert "Verdict: LOW" in output
    assert "Findings" not in output
    assert "Secrets: 0" in output


def test_secret_in_an_otherwise_clean_image_exits_2(tools, capsys):
    tools["trivy"] = json.dumps({"Results": None}).encode()
    tools["grype"] = json.dumps({"matches": []}).encode()
    tools["gitleaks"] = json.dumps([{"File": "image.tar!app/.env", "RuleID": "github-pat", "StartLine": 3}]).encode()
    assert cli.main(["scan", "nginx:latest"]) == 2
    output = capsys.readouterr().out
    assert "Secrets: 1" in output
    assert "github-pat  app/.env:3" in output


def test_system_header_matches_do_not_fail_a_clean_image(tools, capsys):
    matches = [
        ("usr/include/linux/nl80211.h", 3770),
        ("usr/include/mit-krb5/krb5/krb5.h", 8245),
        ("usr/include/sqlite3ext.h", 332),
        ("usr/include/sqlite3ext.h", 488),
        ("usr/include/unicode/ucol.h", 1165),
    ]
    tools["trivy"] = json.dumps({"Results": None}).encode()
    tools["grype"] = json.dumps({"matches": []}).encode()
    tools["gitleaks"] = json.dumps(
        [{"File": f"image.tar!{file}", "RuleID": "generic-api-key", "StartLine": line} for file, line in matches]
    ).encode()
    assert cli.main(["scan", "clean:latest"]) == 0
    output = capsys.readouterr().out
    assert "Secrets: 0" in output
    assert "Possible secrets (don't affect the verdict): 5" in output
    assert "generic-api-key  usr/include/sqlite3ext.h:332" in output


def test_missing_gitleaks_does_not_stop_the_scan(tools, capsys):
    tools["gitleaks"] = None
    assert cli.main(["scan", "nginx:latest"]) == 2
    output = capsys.readouterr().out
    assert "Secrets: not scanned (Gitleaks is not installed or not on PATH)" in output
    assert "Verdict: HIGH" in output


def test_long_finding_lists_are_shortened(capsys):
    vulnerabilities = [{"cve_id": f"CVE-{i}", "package": "p", "severity": "LOW", "sources": ["trivy"]} for i in range(23)]
    report.render_report({}, [], vulnerabilities, {})
    output = capsys.readouterr().out
    assert output.count("[trivy]") == 20
    assert "... and 3 more" in output


def test_output_survives_a_console_that_cannot_show_a_character(tools, monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr("sys.stdout", stream)
    assert cli.main(["scan", "nginx:latest"]) == 2
    stream.flush()
    assert b"caf?-lib" in stream.buffer.getvalue()


@pytest.mark.parametrize("tool", ["docker", "syft", "trivy", "grype"])
def test_missing_tool_exits_1(tools, capsys, tool):
    tools[tool] = None
    assert cli.main(["scan", "nginx:latest"]) == 1
    assert "not installed" in capsys.readouterr().err
    assert history.get_history("nginx:latest") == []


def test_ai_unavailable_does_not_stop_the_scan(tools, capsys, monkeypatch):
    def fail(vulnerabilities, risk, secrets):
        raise ai.AIError("down")

    monkeypatch.setattr(ai, "generate_analysis", fail)
    assert cli.main(["scan", "nginx:latest"]) == 2
    assert "unavailable (down)" in capsys.readouterr().out
    assert len(history.get_history("nginx:latest")) == 1


def test_history_of_unknown_image(capsys):
    assert cli.main(["history", "nope"]) == 0
    assert "No scan history" in capsys.readouterr().out
