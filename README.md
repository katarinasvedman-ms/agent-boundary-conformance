# Agent Boundary Conformance

Independent, deterministic security requirements and black-box checks for
`katarinasvedman-ms/capability-registry` (local branch: `agent-boundary`).
This repository owns the acceptance conditions. The implementation owns how
those conditions are met. No implementation functions or tests are imported.
No AI decides pass/fail.

**Current runtime security evidence: local protocol simulation only.** A passing local run is
not certification of Agent Boundary, sandbox isolation, or Azure infrastructure.
The implementation checkout at
`C:\Users\kapeltol\src-new\capability-registry` is accessible read-only, including
its local `agent-boundary` branch. The original GitHub lookup used the wrong
repository name; authentication was not the blocker. Documented lease/MCP/assertion
surfaces are identified in the [contract](docs/conformance-contract.md); the complete
deployment adapter contract is still **proposed**, not verified compatible.
The reviewed launcher is not a documented offline/loopback-only secured test
server, so it has not been started. This is a runtime-interface gap, not a login
problem; see the report for the exact prerequisites.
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
| Local implementation evidence | Six independently authored fixtures accepted by the actual public schema and documented offline catalog CLI; no runtime security verdict |
| Deployed evidence | Not obtained; requires the [conformance contract](docs/conformance-contract.md) |
| Assumptions | Observer independence, deployed artifact identity, fault and probe fidelity; not proven by a simulator |
| Enforcement | [Protection and deployment-gate instructions](docs/ci-protection.md); not yet configured or verified |

See the [threat model](docs/threat-model.md),
[mutation matrix](docs/mutation-testing.md), and
[Phase 1 report](docs/reports/01-conformance-foundation.md).

## Local implementation contract check

The fixture generator explicitly maps logical capability IDs, scopes and versions
to schema-valid physical identifiers without merging identities or broadening
permissions. It preserves unapproved, retired, wrong-scope, missing-permission and
privileged negative cases. Validate against the public schema without importing
implementation functions or contacting any service:

```powershell
.\.venv\Scripts\python.exe -m conformance.catalog `
  --implementation-schema 'C:\Users\kapeltol\src-new\capability-registry\contracts\capability.schema.json' `
  --output artifacts\implementation-contract
```

Outputs are `catalog.json`, `identity-map.json` and `compatibility.json`. Successful
schema compatibility is **not** a security pass: the result explicitly records
`runtime_conformance: not_evaluated`. The generator is not a runtime adapter.
External schema references are not fetched. Ordinary CI tests need no second
checkout; the implementation-specific check above is an explicit separate command.
