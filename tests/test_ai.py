import io
import json
import urllib.error

import pytest

from nicymage import ai

RISK = {"score": 67, "verdict": "HIGH"}


def respond(monkeypatch, result):
    requests = []

    def fake_urlopen(request, timeout):
        requests.append(request)
        if isinstance(result, Exception):
            raise result
        return io.BytesIO(result)

    monkeypatch.setattr(ai.urllib.request, "urlopen", fake_urlopen)
    return requests


def test_prompt_lists_worst_findings_first():
    severities = ["LOW", "UNKNOWN", "MEDIUM", None, "CRITICAL", "HIGH", "NEGLIGIBLE"]
    vulnerabilities = [{"cve_id": f"CVE-{s}", "package": "p", "severity": s} for s in severities]
    listed = [line.split()[1] for line in ai._build_prompt(vulnerabilities, RISK).splitlines() if line.startswith("- ")]
    assert listed == ["CVE-CRITICAL", "CVE-HIGH", "CVE-MEDIUM", "CVE-LOW", "CVE-UNKNOWN"]


def test_prompt_mentions_secret_types_but_not_file_paths():
    prompt = ai._build_prompt([], RISK, [
        {"secret_type": "github-pat", "file": "app/.env", "line": 3},
        {"secret_type": "generic-api-key", "file": "krb5.h", "line": 1, "possible": True},
    ])
    assert "1 (types: github-pat)" in prompt
    assert "app/.env" not in prompt
    assert "Top findings" not in prompt


@pytest.mark.parametrize(
    "key, backend",
    [(None, ai.OllamaBackend), ("sk-ant-x", ai.AnthropicBackend), ("sk-proj-x", ai.OpenAIBackend)],
)
def test_backend_selection(monkeypatch, key, backend):
    if key:
        monkeypatch.setenv("NICYMAGE_API_KEY", key)
    assert isinstance(ai.get_backend(), backend)


def test_unrecognized_key(monkeypatch):
    monkeypatch.setenv("NICYMAGE_API_KEY", "nope")
    with pytest.raises(ai.AIError, match="prefix"):
        ai.get_backend()


@pytest.mark.parametrize(
    "key, reply",
    [
        (None, {"response": " ok "}),
        ("sk-ant-x", {"content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": "ok"}]}),
        ("sk-x", {"choices": [{"message": {"content": "ok"}}]}),
    ],
)
def test_reply_parsing(monkeypatch, key, reply):
    if key:
        monkeypatch.setenv("NICYMAGE_API_KEY", key)
    requests = respond(monkeypatch, json.dumps(reply).encode())
    assert ai.generate_analysis([], RISK) == "ok"
    assert len(requests) == 1


@pytest.mark.parametrize("result", [urllib.error.URLError("refused"), TimeoutError("timed out"), b"not json"])
def test_request_failures_become_ai_errors(monkeypatch, result):
    respond(monkeypatch, result)
    with pytest.raises(ai.AIError):
        ai.generate_analysis([], RISK)


def http_error(code, body):
    return urllib.error.HTTPError("http://x", code, "reason", {}, io.BytesIO(body))


@pytest.mark.parametrize(
    "error, message",
    [
        (http_error(401, b'{"error": {"message": "Incorrect API key: sk-x"}}'), "NICYMAGE_API_KEY was rejected (HTTP 401)"),
        (http_error(404, b'{"error": "model \'llama3.1\' not found"}'), "HTTP 404: model 'llama3.1' not found"),
        (http_error(429, b'{"error": {"message": "rate limited"}}'), "HTTP 429: rate limited"),
        (http_error(500, b"<html>"), "HTTP 500: reason"),
    ],
)
def test_http_errors_are_explained(monkeypatch, error, message):
    respond(monkeypatch, error)
    with pytest.raises(ai.AIError) as caught:
        ai.generate_analysis([], RISK)
    assert message in str(caught.value)
    assert "sk-x" not in str(caught.value)


@pytest.mark.parametrize(
    "key, reply",
    [
        (None, {"response": " "}),
        ("sk-ant-x", {"content": []}),
        ("sk-x", {"choices": []}),
        ("sk-x", {"choices": [{"message": {"content": None}}]}),
    ],
)
def test_empty_reply(monkeypatch, key, reply):
    if key:
        monkeypatch.setenv("NICYMAGE_API_KEY", key)
    respond(monkeypatch, json.dumps(reply).encode())
    with pytest.raises(ai.AIError, match="empty reply"):
        ai.generate_analysis([], RISK)
