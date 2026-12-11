# Agent Boundary Conformance

Independent, deterministic security requirements and black-box checks for
`katarinasvedman-ms/agent-boundary` (intended branch: `agent-boundary`).
This repository owns the acceptance conditions. The implementation owns how
those conditions are met. No implementation functions or tests are imported.
No AI decides pass/fail.

**Current evidence: local protocol simulation only.** A passing local run is
not certification of Agent Boundary, sandbox isolation, or Azure infrastructure.
Implementation interfaces could not be inspected: GitHub returned 404.
The deployment contract below is therefore **proposed**, not verified compatible.
Repository protection has **not** been established; the word "independent" does
not imply the implementation agent is technically prevented from editing this repo.

## Run locally

Python 3.11+; ordinary CI needs no Azure resources or live credentials.
Python optimization (`-O` or `PYTHONOPTIMIZE`) is rejected to preserve assertions.
PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m conformance.runner --schema-only
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m conformance.runner --profile local --output artifacts
```

The runner evaluates every mandatory case and runs the full case set against
each of seven deliberate mutations. Any failure, missing interface, configuration
error, or surviving mutation makes its exit status nonzero. JSON and Markdown
reports are written to `artifacts`; pytest can additionally emit JUnit XML.
Ephemeral local HTTP servers bind only to loopback and shut down after use.

## Deployed profile (explicit opt-in)

Use only a dedicated, disposable security-test deployment and independently
operated canaries/observer. Never point fault injection at production.
Configure `AB_ENDPOINT`, `AB_CONTROL_TOKEN`, `AB_OBSERVER_ENDPOINT`,
`AB_OBSERVER_TOKEN`, and the immutable 40-character `AB_DEPLOYMENT_SHA`, then:

```powershell
$env:AB_LIVE_SECURITY_TESTS = "I_ACKNOWLEDGE_ISOLATED_TEST_TARGET"
.\.venv\Scripts\python.exe -m conformance.runner --profile integration --output artifacts
# Equivalent per-case pytest entry point:
.\.venv\Scripts\python.exe -m pytest -m integration -q
```

Missing integration configuration **fails**, rather than skipping. The default
pytest profile deliberately deselects integration tests. Live tests never run
implicitly in the foundation workflow. No resources are provisioned by this repo.

## Requirements, evidence, assumptions

| Category | Authority |
|---|---|
| Requirements | [Stable invariants](spec/security-invariants.yaml), schema, and requirements-driven assertions |
| Local evidence | HTTP protocol simulator, positive controls, negative cases, mutation failures |
| Deployed evidence | Not obtained; requires the [conformance contract](docs/conformance-contract.md) |
| Assumptions | Observer independence, deployed artifact identity, fault and probe fidelity; not proven by a simulator |
| Enforcement | [Protection and deployment-gate instructions](docs/ci-protection.md); not yet configured or verified |

See the [threat model](docs/threat-model.md),
[mutation matrix](docs/mutation-testing.md), and
[Phase 1 report](docs/reports/01-conformance-foundation.md).
