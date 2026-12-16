# Agent Boundary Conformance

Independent deterministic security requirements, fixtures and black-box checks for
the PUBLIC `katarinasvedman-ms/capability-registry`, development branch
`agent-boundary`. This repository is also PUBLIC. A conformance target is an
exact **pushed 40-character implementation commit SHA**, never a working tree.
The coding agent may read the suite but must not control the safety conditions.
No implementation tests/internal functions are imported; no AI decides pass/fail.

**Current evidence is local protocol simulation, not implementation certification.**
The suite defines **29 mandatory invariants, 80 cases and 20 mutants** across
AB-LEASE, AB-SANDBOX, AB-REGISTRY, AB-GATEWAY and AB-AUDIT.
Missing/incomplete mandatory evaluation or any surviving mutant fails the run.
This phase does not run/modify the implementation, push, change GitHub settings
or provision Azure.

## Repository separation: current setup and production guidance

### Why separation matters
The implementation (`capability-registry`, branch `agent-boundary`) is developed by an
autonomous coding agent. This repository defines the conditions under which Agent Boundary
is considered safe. If the same agent could change both, it could, even unintentionally,
weaken a security requirement and adjust the tests to match.

> The coding agent may change how Agent Boundary works, but it must not be able to change
> the conditions under which Agent Boundary is considered safe.

### Current setup in this reference project (not technically enforced)
- Both repositories are public under one personal account.
- The coding agent runs in the owner's VS Code session and uses the owner's GitHub
  credential, which has admin rights on both repositories.
- Separation is **procedural**:
  - Conformance runs use a pinned suite tag that only the owner moves.
  - Conformance changes are reviewed before the tag is moved.
  - Implementation prompts instruct the agent not to read, clone or modify this repository.
- This protects against accidental changes, not against a deliberately misbehaving agent.
  Nothing here should be read as proof that the coding agent *cannot* change the
  security tests.

### What a real setup should do
1. **Give the coding agent its own identity.** Use a fine-grained token, GitHub App or
   machine user with write access to the implementation repository only, no `Workflows`
   permission, and no write access to this repository.
2. **Isolate the agent's environment** so it cannot pick up a human's credentials. Use a
   dev container, a Codespace or a dedicated runner. Verify this with real push probes:
   a push to the implementation succeeds, while pushes to this repository and to workflow
   files are rejected.
3. **Run conformance under a separate gate identity** (for example a GitHub App) that the
   coding agent cannot use, against an exact implementation commit SHA and a pinned
   suite version.
4. **Protect the result.** Only the gate identity may create `verified/*` refs, or promote
   commits to a protected branch. Enforce this with rulesets, which requires a public repo,
   GitHub Pro/Team or an organization.
5. **Keep secrets away from untrusted code.** Live runs should be `workflow_dispatch` or
   scheduled only, use a protected environment, pin actions to commit SHAs, use
   least-privilege `permissions:`, and never use `pull_request_target`.
6. **Defend against gaming, not just tampering.** Use black-box tests, no test controls
   reachable in production builds, mutation testing, and live runs against the deployed
   system. Credential separation does not stop an implementation that behaves
   differently under test.
7. **Change security requirements only through an explicit, reviewed process**
   owned by people outside the implementation team.

### Status
| Control | Status |
|---|---|
| Pinned suite version | Procedural |
| Separate coding-agent identity | Not in place (dev container prepared, unverified) |
| Gate identity and protected `verified/*` refs | Not in place |
| Black-box and mutation coverage | In progress, see `docs/reports/` |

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

Both pytest and the runner execute the **full 80-case suite per mutant**, after
the healthy baseline passes. This includes deny-all, killed by authorized allow
paths, as well as unsafe allow regressions. Servers bind ephemeral loopback ports
and shut down. `artifacts/result.json` contains per-case/per-invariant results,
every mutant's full matrix and killing case, plus five-family mutation coverage;
`artifacts/report.md` is human-readable. Reports contain no bearer values.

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
[Phase 2 report](docs/reports/02-coverage-and-traceability.md).

## Fixture-schema portability helper

`conformance/catalog.py` generates six independent synthetic records and an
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
