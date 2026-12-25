# Nicymage

A local-first container image security auditor. Point it at a Docker image and it tells you whether to trust it: known vulnerabilities, leaked secrets and a single risk verdict, with an optional AI explanation.

Scans run on your own machine. No account or paid API is needed.

```
$ nicymage scan my-app:latest
Image: my-app:latest
Digest: sha256:4f1c...

Packages: 212

Vulnerabilities:
  CRITICAL: 1
  HIGH: 1
  MEDIUM: 1
  LOW: 0
  UNKNOWN: 0

Findings (found by):
  CRITICAL   CVE-2019-10744  lodash  fixed in 4.17.12  [trivy, grype]
  HIGH       CVE-2021-23337  lodash  fixed in 4.17.21  [trivy, grype]
  MEDIUM     CVE-2020-28500  lodash  fixed in 4.17.21  [grype]

Secrets: 0

Score: 68 / 100
Verdict: HIGH
```

*Sample output. The AI analysis is printed after the verdict.*

## Install

You need Python 3.9 or later, and these tools on your `PATH`:

| Tool | Used for | Required |
|---|---|---|
| [Docker](https://docs.docker.com/get-docker/) (running) | Reading the image | Yes |
| [Syft](https://github.com/anchore/syft#installation) | Listing packages | Yes |
| [Trivy](https://trivy.dev/docs/latest/getting-started/installation/) | Finding vulnerabilities | Yes |
| [Grype](https://github.com/anchore/grype#installation) | Cross-checking vulnerabilities | Yes |
| [Gitleaks](https://github.com/gitleaks/gitleaks#installing) | Finding leaked secrets | No, but without it secrets are reported as "not scanned" |
| [Ollama](https://ollama.com/download) | AI analysis | No, see [AI analysis](#ai-analysis) |

Gitleaks must be recent enough to read archives; v8.30.1 is known to work.

Then install Nicymage:

```
pip install git+https://github.com/00AR/Nicymage
```

## Command line

The image must already be on your machine, so pull or build it first:

```
docker pull nginx:latest
nicymage scan nginx:latest
nicymage history nginx:latest
```

The first scan is slower because Trivy and Grype download their vulnerability databases. Past scans are stored in `~/.nicymage/history.db`.

`nicymage scan` returns an exit code you can use in scripts:

| Exit code | Meaning |
|---|---|
| 0 | Verdict is LOW or MEDIUM |
| 1 | The scan could not run, for example a tool or the image is missing |
| 2 | Verdict is HIGH (also returned for invalid command-line arguments) |

Any CRITICAL vulnerability or leaked secret in a known key format (such as a GitHub token or private key) makes the verdict HIGH. Less certain matches are listed as "possible secrets" for you to check, and don't affect the verdict. The full formula is in [docs/PROJECT.md](docs/PROJECT.md#risk-score-formula).

## Web UI and API

```
python -m nicymage.api
```

Open http://127.0.0.1:8000 for the web UI, or call the API:

```
curl -X POST http://127.0.0.1:8000/scan -H "Content-Type: application/json" -d '{"image": "nginx:latest"}'
curl http://127.0.0.1:8000/history/nginx:latest
```

Interactive API docs are at http://127.0.0.1:8000/docs.

The API has no authentication and is meant for local use only. Don't expose it to a network.

## GitHub Action

Fail a build when its image gets a HIGH verdict:

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: docker build -t my-app:latest .
      - uses: 00AR/Nicymage@main
        with:
          image: my-app:latest
```

The action installs all the scanners itself, and pulls the image if it wasn't built in the same job. For builds you depend on, replace `main` with a commit SHA so the action can't change unexpectedly.

## AI analysis

The AI explains the top findings and suggests fixes. It never changes the score or verdict, and if it isn't available the scan still completes.

**Local (default):** install Ollama, then download the model:

```
ollama pull llama3.1
```

**Hosted:** set `NICYMAGE_API_KEY` to an Anthropic (`sk-ant-...`) or OpenAI (`sk-...`) key. The provider is chosen from the key's prefix.

With a hosted provider, this data leaves your machine: the score and verdict, the top 5 findings (CVE ID, package name, severity and fixed version), and the number and types of any leaked secrets. The secrets themselves, their file paths and the image name are not sent.

## Limitations

- Secret scanning covers the image's final files. Secrets deleted in a later layer or set as environment variables are not detected.
- Vulnerabilities in Java packages may be counted twice when Trivy and Grype name the package differently.

## Development

```
git clone https://github.com/00AR/Nicymage
cd Nicymage
pip install -e ".[dev]"
python -m pytest
```

The tests don't need Docker or any scanner. The project's scope and roadmap are in [docs/PROJECT.md](docs/PROJECT.md).

## License

[MIT](LICENSE)
