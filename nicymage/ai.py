import json
import os
import urllib.error
import urllib.request

from .score import severity_rank
from .secrets import confirmed_secrets

OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3.1"
OLLAMA_TIMEOUT = 120

ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_MODEL = "claude-haiku-5-5"

OPENAI_URL = "https://api.openai.com/v1/chat/completions"
OPENAI_MODEL = "gpt-4o-mini"

TOP_N_FINDINGS = 5


class AIError(Exception):
    pass


def _build_prompt(vulnerabilities: list, risk: dict, secrets: list = ()) -> str:
    top = sorted(vulnerabilities, key=severity_rank, reverse=True)[:TOP_N_FINDINGS]
    lines = [f"Overall risk score: {risk.get('score')}/100, verdict: {risk.get('verdict')}."]
    secrets = confirmed_secrets(secrets)
    if secrets:
        secret_types = ", ".join(sorted({str(secret.get("secret_type")) for secret in secrets}))
        lines.append(f"Leaked secrets found in the image: {len(secrets)} (types: {secret_types}). Any of these makes the verdict HIGH.")
    if top:
        lines.append("Top findings:")
    for vuln in top:
        lines.append(
            f"- {vuln.get('cve_id')} in {vuln.get('package')} "
            f"(severity: {vuln.get('severity')}, fixed_version: {vuln.get('fixed_version')})"
        )
    lines.append("For each finding above, briefly explain why it matters and suggest a remediation step.")
    return "\n".join(lines)


def _http_error_message(exc: urllib.error.HTTPError) -> str:
    if exc.code in (401, 403):
        return f"the API key in NICYMAGE_API_KEY was rejected (HTTP {exc.code})"
    try:
        error = json.loads(exc.read().decode("utf-8"))["error"]
        detail = error["message"] if isinstance(error, dict) else error
    except (OSError, ValueError, KeyError, TypeError):
        detail = exc.reason
    return f"HTTP {exc.code}: {detail}"


def _post_json(url: str, headers: dict, payload: dict, timeout: int = 30) -> dict:
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise AIError(_http_error_message(exc))
    except (OSError, ValueError) as exc:
        raise AIError(f"request to {url} failed: {exc}")


class OllamaBackend:
    def explain(self, prompt: str) -> str:
        result = _post_json(
            OLLAMA_URL,
            {"Content-Type": "application/json"},
            {"model": OLLAMA_MODEL, "prompt": prompt, "stream": False},
            timeout=OLLAMA_TIMEOUT,
        )
        return result.get("response", "").strip()


class AnthropicBackend:
    def __init__(self, api_key: str):
        self.api_key = api_key

    def explain(self, prompt: str) -> str:
        result = _post_json(
            ANTHROPIC_URL,
            {
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            {
                "model": ANTHROPIC_MODEL,
                "max_tokens": 4096,
                "output_config": {"effort": "low"},
                "messages": [{"role": "user", "content": prompt}],
            },
        )
        blocks = result.get("content", [])
        return "".join(block.get("text", "") for block in blocks).strip()


class OpenAIBackend:
    def __init__(self, api_key: str):
        self.api_key = api_key

    def explain(self, prompt: str) -> str:
        result = _post_json(
            OPENAI_URL,
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            {
                "model": OPENAI_MODEL,
                "messages": [{"role": "user", "content": prompt}],
            },
        )
        choices = result.get("choices", [])
        return (choices[0]["message"]["content"] or "").strip() if choices else ""


def get_backend():
    api_key = os.environ.get("NICYMAGE_API_KEY")
    if not api_key:
        return OllamaBackend()
    if api_key.startswith("sk-ant-"):
        return AnthropicBackend(api_key)
    if api_key.startswith("sk-"):
        return OpenAIBackend(api_key)
    raise AIError("NICYMAGE_API_KEY is set but its prefix doesn't match a supported provider (Anthropic or OpenAI)")


def generate_analysis(vulnerabilities: list, risk: dict, secrets: list = ()) -> str:
    reply = get_backend().explain(_build_prompt(vulnerabilities, risk, secrets))
    if not reply:
        raise AIError("the model returned an empty reply")
    return reply
