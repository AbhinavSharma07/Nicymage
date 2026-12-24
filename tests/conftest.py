import json
import subprocess
import sys
from pathlib import Path

import pytest

from nicymage import history

FIXTURES = Path(__file__).parent / "fixtures"

DOCKER_OUTPUT = json.dumps([{"Id": "sha256:id", "RepoDigests": ["nginx@sha256:digest"], "Size": 1}])
SYFT_OUTPUT = json.dumps({"artifacts": [{"name": "openssl", "version": "3.0", "type": "deb"}]})

real_run = subprocess.run


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    db_path = tmp_path / "home" / "history.db"
    monkeypatch.setattr(history.record_scan, "__defaults__", (db_path,))
    monkeypatch.setattr(history.get_history, "__defaults__", (db_path,))
    monkeypatch.delenv("NICYMAGE_API_KEY", raising=False)


@pytest.fixture
def tools(monkeypatch):
    outputs = {
        "docker": DOCKER_OUTPUT.encode(),
        "syft": SYFT_OUTPUT.encode(),
        "trivy": (FIXTURES / "trivy.json").read_bytes(),
        "grype": (FIXTURES / "grype.json").read_bytes(),
        "gitleaks": b"[]",
    }

    def fake_run(command, **kwargs):
        output = outputs.get(command[0])
        if output is None:
            raise FileNotFoundError(command[0])
        if isinstance(output, Exception):
            script, args = "import sys; sys.exit(sys.argv[1])", [str(output)]
        else:
            script, args = "import sys; sys.stdout.buffer.write(bytes.fromhex(sys.argv[1]))", [output.hex()]
        return real_run([sys.executable, "-c", script, *args], **kwargs)

    monkeypatch.setattr(subprocess, "run", fake_run)
    return outputs
