import json

import pytest

from nicymage import secrets
from nicymage.metadata import DockerError


def test_findings_are_normalized_without_the_secret(tools):
    tools["gitleaks"] = json.dumps(
        [{"File": "tmp/x/image.tar!app/config.env", "RuleID": "github-pat", "StartLine": 2, "Secret": "REDACTED"}]
    ).encode()
    assert secrets.scan_secrets("nginx:latest") == [{"file": "app/config.env", "secret_type": "github-pat", "line": 2, "possible": False}]


def test_generic_matches_are_only_possible_secrets(tools):
    tools["gitleaks"] = json.dumps(
        [{"File": "image.tar!usr/include/sqlite3ext.h", "RuleID": "generic-api-key", "StartLine": 332}]
    ).encode()
    found = secrets.scan_secrets("node:6")
    assert secrets.possible_secrets(found) == found
    assert secrets.confirmed_secrets(found) == []


@pytest.mark.parametrize("output", [b"[]", b"null", b""])
def test_clean_image(tools, output):
    tools["gitleaks"] = output
    assert secrets.scan_secrets("nginx:latest") == []


def test_missing_gitleaks(tools):
    tools["gitleaks"] = None
    with pytest.raises(secrets.GitleaksError, match="not installed"):
        secrets.scan_secrets("nginx:latest")


def test_failing_gitleaks(tools):
    tools["gitleaks"] = RuntimeError("unknown flag")
    with pytest.raises(secrets.GitleaksError, match="unknown flag"):
        secrets.scan_secrets("nginx:latest")


def test_docker_failure(tools):
    tools["docker"] = RuntimeError("boom")
    with pytest.raises(DockerError, match="docker create failed: boom"):
        secrets.scan_secrets("nginx:latest")


def test_container_is_removed_when_export_fails(monkeypatch):
    calls = []

    def fake_docker(*args):
        calls.append(args[0])
        if args[0] == "export":
            raise DockerError("disk full")
        return "id"

    monkeypatch.setattr(secrets, "_run_docker", fake_docker)
    with pytest.raises(DockerError, match="disk full"):
        secrets.scan_secrets("nginx:latest")
    assert calls == ["create", "export", "rm"]
