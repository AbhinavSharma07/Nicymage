# Nicymage

A local-first, AI-assisted container image security auditor. Point it at a Docker image and it tells you whether to trust it — SBOM, known vulnerabilities, and a risk score, with everything running on your own machine. No cloud, no registry, no paid API required to get value out of it.

## MVP scope (V1)

```
nicymage scan <image>
```

Pipeline:
1. Pull image metadata (digest, size, base image) via Docker
2. Generate an SBOM via Syft
3. Scan the SBOM for known CVEs via Trivy
4. Compute a risk score from a heuristic (severity × whether a fix is available)
5. Print a terminal report (packages found, vuln counts by severity, score, verdict), with a non-zero exit code on a HIGH verdict

Language: Python. Storage: none (stateless, single scan in/out) — history comes in V2.

### Risk score formula

Each finding contributes points by severity, multiplied by 1.5 if no fixed version is available:

| Severity | Points | Points with no fix |
|---|---|---|
| CRITICAL | 40 | 60 |
| HIGH | 20 | 30 |
| MEDIUM | 8 | 12 |
| LOW | 2 | 3 |
| UNKNOWN or any other label | 1 | 1.5 |

1. Add up the CRITICAL, HIGH and MEDIUM points.
2. Add the points from all other findings, limited to 33 in total, so minor findings alone can't raise the verdict above LOW.
3. Round to a whole number and cap at 100.
4. If there is any CRITICAL finding or any leaked secret in a known key format, raise the score to at least 67. Matches from Gitleaks' `generic-api-key` rule are guesses, so they are listed as possible secrets and don't affect the score.

| Score | Verdict |
|---|---|
| 67-100 | HIGH (`nicymage scan` exits with code 2) |
| 34-66 | MEDIUM |
| 0-33 | LOW |

When Trivy and Grype report the same vulnerability in the same package, even if one uses its CVE ID and the other its GHSA ID, the finding counts once, using the higher severity and whichever fixed version is known (Trivy's if both report one).

### Out of scope for V1
- AI-generated analysis/remediation (heuristic score only)
- Grype cross-check
- Dependency graph correlation (direct vs. transitive)
- Secret scanning (Gitleaks)
- Image signing (Cosign)
- Any Kubernetes or cloud integration

## Roadmap (post-MVP)

- **V2 — Supply-chain depth**: Grype cross-check, dependency graph correlation, Gitleaks secret detection, Cosign signing/verification, local scan history (SQLite) with diffing between scans of the same image.
- **V3 — AI + DX**: add AI analysis (local via Ollama, or pluggable to a hosted API) that explains why a finding matters and suggests remediation. It explains the heuristic score and doesn't replace it. Wrap the core in a FastAPI REST API + simple web UI + GitHub Action for CI use.
- **V4 — Local Kubernetes** (optional): run against a `kind` cluster, gate deploys with Kyverno, add Falco for runtime detection.
- **V5 — Optional cloud demo**: point it at a real registry (ECR/GCR/OCI) — only if useful for a portfolio demo, not required for the tool to work.

See #1 for the original discussion and any scope changes since this was written.
