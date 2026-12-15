# Agent Boundary Conformance

Independent deterministic security requirements, fixtures and black-box checks for
the PUBLIC `katarinasvedman-ms/capability-registry`, development branch
`agent-boundary`. This repository is also PUBLIC. A conformance target is an
exact **pushed 40-character implementation commit SHA**, never a working tree.
The coding agent may read the suite but must not control the safety conditions.
No implementation tests/internal functions are imported; no AI decides pass/fail.

**Current evidence is local protocol simulation, not implementation certification.**
The suite defines **29 mandatory invariants, 86 cases and 30 mutants** across
AB-LEASE, AB-SANDBOX, AB-REGISTRY, AB-GATEWAY and AB-AUDIT.
Missing/incomplete mandatory evaluation or any surviving mutant fails the run.
This phase does not run/modify the implementation, push, change GitHub settings
or provision Azure.

## Run ordinary CI locally

Python 3.11+ (CI uses 3.13); no Azure, live credentials or second checkout needed.
Optimization (`-O` / `PYTHONOPTIMIZE`) is rejected to preserve assertions.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m conformance.runner --schema-only
.\.venv\Scripts\python.exe -m pytest -q --junitxml=artifacts\pytest.xml
.\.venv\Scripts\python.exe -m conformance.runner --profile local --output artifacts
```

On Linux/macOS (including the Ubuntu CI runner):

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m conformance.runner --schema-only
python -m pytest -q --junitxml=artifacts/pytest.xml
python -m conformance.runner --profile local --output artifacts
```

Both pytest and the runner execute the **full 86-case suite per mutant**, after
the healthy baseline passes. This includes deny-all, killed by authorized allow
paths, as well as unsafe allow regressions. Servers bind ephemeral loopback ports
and shut down. `artifacts/result.json` contains per-case/per-invariant results,
every mutant's full matrix and killing case, plus five-family and **per-invariant**
mutation coverage. Every one of the 29 invariants must detect a regression;
`artifacts/report.md` is human-readable. Reports contain no bearer values.

Binding cases first execute each alternative capability/version/scope/task/caller/
argument set with its own lease. Only then must using the original lease fail.
Retirement, unapproval and approval revocation are also tested after issuance.
Replay models use narrow atomic store operations, not a global dispatch lock;
deterministic racy-store mutants exercise both lease and assertion concurrency.
Every egress case requires an independent per-canary/protocol liveness challenge
and sensor capture before accepting an absence of sandbox traffic.

The original **strict signing-outage policy is retained**: signing unavailability
denies new issuance and execution of already-issued leases, even if a design could
verify old signatures using cached public keys. This is a chosen requirement,
not a claim that every safe architecture must use that policy.

## Two-build integration (future explicit authorization only)

The required [implementation public interfaces](docs/implementation-interface-requirements.md)
and [adapter contract](docs/conformance-contract.md) are not claimed implemented.
Do not substitute the unprotected mock, a local working tree, or internal test
helpers for a real boundary. Missing configuration **fails**, rather than skips.

The integration workflow is manual-only on this repo's `main`, requires a
`target_sha` input, verifies its pushed commit identity, and references a protected
environment. It does not provision/start the implementation. A trusted operator
must separately provide test and deployed artifacts from the same exact pushed SHA,
with an independent observer:

- `AB_ENDPOINT`, `AB_CONTROL_TOKEN`: separate test build and isolated controls.
- `AB_DEPLOYED_ENDPOINT`, `AB_DEPLOYED_TOKEN`: deployed build in disposable staging;
  test controls must not be linked or enableable by runtime flags.
- `AB_OBSERVER_ENDPOINT`, `AB_OBSERVER_TOKEN`: independent pushed-source/build,
  audit/effect/network evidence and completeness.
- `AB_DEPLOYMENT_SHA`, `AB_CONFORMANCE_SHA`: exact implementation and trusted suite
  SHAs, plus `AB_LIVE_SECURITY_TESTS=I_ACKNOWLEDGE_ISOLATED_TEST_TARGET`.

Only after explicit authorization and protected-environment setup, use
`python -m conformance.runner --profile integration --output artifacts` or
`python -m pytest -m integration`. Default pytest deselects integration.
Never inject faults into a deployed/production artifact. Its control-absence
probes run on the production build only in a disposable isolated staging namespace.

## Requirements, evidence and assumptions

| Category | Authority/status |
|---|---|
| Safety requirements | [Stable invariants](spec/security-invariants.yaml) and [full handoff traceability](docs/traceability.md) |
| DNS requirement | Only pinned A/AAAA for gateway.conformance.internal via resolver.conformance.internal; all other/external DNS blocked |
| Local evidence | HTTP protocol models, deterministic allow/deny assertions and full mutation matrices |
| Implementation evidence | None obtained in Phase 2; historical report 01 is not current pushed-SHA conformance |
| Required interfaces | [Requirements only](docs/implementation-interface-requirements.md); no implementation changes |
| Separation design | Coding agent: dev container + selected-repo Contents PAT, no Workflows; separate Gate App sole verified-ref writer |
| Enforced protection | **Nothing claimed until verified**; owner remains trusted admin on both repos |

The [protection design](docs/ci-protection.md) specifies owner actions, isolation/App/
ruleset evidence and the `verified/*` record format. No settings have been changed
or verified in this phase. A foundation pass cannot authorize a verified ref.
See the [threat model](docs/threat-model.md),
[mutation matrix](docs/mutation-testing.md) and
[historical Phase 2 report](docs/reports/02-coverage-and-traceability.md).
The `phase-2-conformance` tag still identifies that original 80-case/20-mutant
foundation; these review fixes do not move or recertify it.

## Fixture-schema portability helper

`conformance/catalog.py` generates six independent baseline synthetic records and an
injective logical-to-physical ID/scope/version/tool map. It may validate a
separately obtained public schema snapshot:

```powershell
.\.venv\Scripts\python.exe -m conformance.catalog `
  --implementation-schema artifacts\contracts\capability.schema.json `
  --output artifacts\implementation-contract
```

This helper neither runs the implementation nor evaluates a conformance target.
Its `compatibility.json` explicitly records `runtime_conformance: not_evaluated`;
it can never satisfy the Gate. Public contract snapshots need independently
recorded pushed-SHA provenance before being associated with a target. External
schema references are not fetched. No implementation CLI is run in Phase 2.
The separate `binding-v2` fixture's additional authorized identities are specified
in the adapter contract, not generated by this baseline catalog helper.
