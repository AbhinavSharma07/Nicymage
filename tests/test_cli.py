import json

import pytest

from nicymage import ai, cli, history


@pytest.fixture(autouse=True)
def analysis(monkeypatch):
    monkeypatch.setattr(ai, "generate_analysis", lambda vulnerabilities, risk: "patch openssl")


def test_high_verdict_exits_2_and_is_recorded(tools, capsys):
    assert cli.main(["scan", "nginx:latest"]) == 2
    output = capsys.readouterr().out
    assert "Digest: sha256:digest" in output
    assert "CRITICAL: 1" in output
    assert "Verdict: HIGH" in output
    assert "patch openssl" in output

    assert cli.main(["history", "nginx:latest"]) == 0
    assert "verdict=HIGH" in capsys.readouterr().out


def test_clean_image_exits_0(tools, capsys):
    tools["trivy"] = json.dumps({"Results": None}).encode()
    tools["grype"] = json.dumps({"matches": []}).encode()
    assert cli.main(["scan", "nginx:latest"]) == 0
    assert "Verdict: LOW" in capsys.readouterr().out


@pytest.mark.parametrize("tool", ["docker", "syft", "trivy", "grype"])
def test_missing_tool_exits_1(tools, capsys, tool):
    tools[tool] = None
    assert cli.main(["scan", "nginx:latest"]) == 1
    assert "not installed" in capsys.readouterr().err
    assert history.get_history("nginx:latest") == []


def test_ai_unavailable_does_not_stop_the_scan(tools, capsys, monkeypatch):
    def fail(vulnerabilities, risk):
        raise ai.AIError("down")

    monkeypatch.setattr(ai, "generate_analysis", fail)
    assert cli.main(["scan", "nginx:latest"]) == 2
    assert "unavailable (down)" in capsys.readouterr().out
    assert len(history.get_history("nginx:latest")) == 1


def test_history_of_unknown_image(capsys):
    assert cli.main(["history", "nope"]) == 0
    assert "No scan history" in capsys.readouterr().out
