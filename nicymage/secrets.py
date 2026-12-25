import json
import os
import subprocess
import tempfile

from .metadata import DockerError

ARCHIVE_NAME = "image.tar"
GUESSING_RULES = ("generic-api-key",)


class GitleaksError(Exception):
    pass


def _run_docker(*args: str) -> str:
    try:
        result = subprocess.run(["docker", *args], capture_output=True, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise DockerError("Docker is not installed or not on PATH")

    if result.returncode != 0:
        raise DockerError(f"docker {args[0]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def _export_image_filesystem(image: str, archive_path: str) -> None:
    container_id = _run_docker("create", image, "nicymage")
    try:
        _run_docker("export", "-o", archive_path, container_id)
    finally:
        _run_docker("rm", "-f", container_id)


def _run_gitleaks(directory: str) -> list:
    try:
        result = subprocess.run(
            [
                "gitleaks", "dir", directory, "--max-archive-depth", "1", "--redact", "--no-banner",
                "-f", "json", "-r", "-", "--exit-code", "0",
            ],
            capture_output=True,
            encoding="utf-8", errors="replace",
        )
    except FileNotFoundError:
        raise GitleaksError("Gitleaks is not installed or not on PATH")

    if result.returncode != 0:
        raise GitleaksError(f"gitleaks failed: {result.stderr.strip()}")
    return json.loads(result.stdout or "[]") or []


def scan_secrets(image: str) -> list:
    with tempfile.TemporaryDirectory() as directory:
        _export_image_filesystem(image, os.path.join(directory, ARCHIVE_NAME))
        raw_findings = _run_gitleaks(directory)

    return [
        {
            "file": (finding.get("File") or "").split(f"{ARCHIVE_NAME}!")[-1],
            "secret_type": finding.get("RuleID"),
            "line": finding.get("StartLine"),
            "possible": finding.get("RuleID") in GUESSING_RULES,
        }
        for finding in raw_findings
    ]


def confirmed_secrets(secrets: list) -> list:
    return [secret for secret in secrets if not secret.get("possible")]


def possible_secrets(secrets: list) -> list:
    return [secret for secret in secrets if secret.get("possible")]


def try_scan_secrets(image: str) -> tuple:
    try:
        return scan_secrets(image), None
    except (DockerError, GitleaksError) as exc:
        return [], str(exc)
