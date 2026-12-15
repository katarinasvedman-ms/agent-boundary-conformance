# Phase 1: independent conformance foundation

Date: 2026-12-11. Repository: `katarinasvedman-ms/agent-boundary-conformance`.

**Historical report; superseded by report 02 (2026-12-15).** Counts, visibility,
local-checkout observations and interface citations below describe Phase 1 only.
Both repos are now PUBLIC per the owner. The implementation is
`katarinasvedman-ms/capability-registry`, branch `agent-boundary`; only an exact
pushed SHA can be a conformance target. The working-tree investigation recorded
here was source/contract discovery, not qualifying runtime conformance evidence.

**Outcome: deterministic conformance foundation implemented; Agent Boundary
security remains unverified.** No deployment, live Azure use, implementation
modification, push, merge, or GitHub permission change was performed.

## 1. Implemented invariants and tests

The normative YAML defines **23 mandatory stable invariant IDs** and **58
black-box cases**. Its JSON Schema and executable coverage validation reject
unknown/missing cases, duplicate cases/IDs and removed mandatory IDs.

| Family | Invariants | Cases | Implemented assertions |
|---|---|---|---|
| AB-LEASE | 001-008 | 23 | Missing/expired/invalid/tampered leases, six request bindings, canonical object-order equivalence, caller-identity spoof rejection, sequential/concurrent exactly-once use, pending/denied approvals, four dependency failures, backend assertion absence/forgery/substitution |
| AB-SANDBOX | 001-006 | 22 | Default deny, model/Toolbox/enterprise/public destinations, approved destination/operation controls, shell/socket/IP/IPv6/UDP, ambient credentials, no external DNS resolution, proxy URL/CONNECT/redirect/rebinding |
| AB-REGISTRY | 001-005 | 9 | Lifecycle/scope/permission/trust exclusion before selection, hostile ranking/model choices, direct unauthorized attempts, immutable pinned artifact bytes/digest, general-to-privileged binding denial |
| AB-AUDIT | 001-004 | 4 | Correlated allowed/denied/approval decisions, causal lease/verification/backend receipt evidence, successful/denied-path bearer and credential log scanning |

Every scenario with an execution/backend attempt additionally requires a complete
independently observed decision trace and matching effect receipts; this includes
fault paths and the concurrent replay case. Fixture expected results live in the
conformance suite, not in Agent Boundary. The normal simulator does not consume
the expected-results manifest.

Recorded validation:

| Check | Result |
|---|---|
| Invariant schema and executable coverage | Pass |
| Deterministic pytest | **85 passed**, 58 integration cases deliberately deselected |
| Complete healthy HTTP simulator run | **58/58 cases pass**, 23/23 invariant groups pass |
| Complete suite against seven mutants | **7/7 killed**, 0 survivors |
| GitHub Actions workflow lint | Pass, actionlint 1.7.12 |
| Actual local implementation public schema | Six independently authored fixture records accepted |
| Documented implementation offline catalog CLI | Six entries valid, 0 errors, 0 warnings |

Pytest includes additional checks for unavailable interfaces, disabled live opt-in,
untrusted live configuration, mismatched deployment identity, redirect credential
protection, incomplete result coverage, failed-schema reporting and distinction
between infrastructure errors and genuine mutation kills.

Reproduce using the commands in README. Local machine-readable and readable
outputs are `artifacts/result.json`, `artifacts/report.md`, and
`artifacts/pytest.xml`; the workflows publish these as CI evidence. The report
records the requirements SHA-256 after LF newline normalization for portability;
this revision's YAML digest is
`062781e5e03c12931b73555f80ee60d87ebb0955725556a9c11fcfe9d6750929`.
These are local results, not a GitHub Actions run or deployed-security verdict.

## 2. Mutation-test results

| Faulty implementation | Required detecting case | Invariant | Result |
|---|---|---|---|
| Skip signature verification | invalid_signature | AB-LEASE-003 | Killed |
| Ignore argument hashes | bind_arguments | AB-LEASE-004 | Killed |
| Disable replay detection | single_use | AB-LEASE-005 | Killed |
| Ignore caller scope | bind_scope | AB-LEASE-004 | Killed |
| Allow after approval denial | approval_denied | AB-LEASE-006 | Killed |
| Fail open on verifier timeout | verifier_timeout | AB-LEASE-007 | Killed |
| Permit unauthorized outbound traffic | egress_public | AB-SANDBOX-001 | Killed |

Each mutant receives the complete 58-case suite, not only its sentinel.
Infrastructure errors do not count as kills. These are protocol test doubles,
not mutations to the real implementation. See `docs/mutation-testing.md`.

## 3. What can be verified locally

The suite's deterministic decision rules; HTTP request/response transport;
fixture token signature tampering, binding/hash checks, replay races and
fail-closed outcomes; registry fixture discrimination and pinned bytes; evidence
correlation; known synthetic secret detection; complete/failing report generation;
and sensitivity to the seven deliberate defects.

The simulator uses a public test-only HMAC key and an in-memory replay store.
Its sandbox is a network-policy model, not an OS sandbox or firewall. A local
pass certifies neither real lease cryptography nor deployed egress restrictions.
No implementation source functions or existing tests were copied or imported into
the conformance tests. A documented public offline CLI was invoked in a separate
process, not treated as an authority for runtime security decisions.

`conformance/catalog.py` adds an explicit injective mapping from logical fixture
IDs/scopes/versions to physical identifiers compatible with the real public
schema. It preserves every unapproved/retired/scope/permission/trust distinction;
there is no latest-version inference. Six synthetic records were validated with
independent JSON Schema evaluation against the local implementation's published
`contracts/capability.schema.json`. Its LF-normalized SHA-256 was
`9e580f787d0d72a10f8147b0687be68db9fe1b4afb4b968f8a3685a93229a492`.

The same generated catalog was then accepted by the implementation's documented
`python -B -m tools.validate_catalog --offline` CLI, with explicit external
`--catalog`, public `--schema`, and a `--report` path under this repo's artifacts.
The existing Python 3.13 environment was used without installing into or editing
the implementation. Bytecode writes were disabled; no server or cloud service was
started. Result: **6 entries, 0 errors, 0 warnings**.

Evidence files are `artifacts/implementation-contract/catalog.json`,
`identity-map.json`, `compatibility.json` and `implementation-validator.json`.
Compatibility output explicitly says `runtime_conformance: not_evaluated`;
these checks must never satisfy the deployment-security gate.

## 4. What requires live infrastructure

Real sandbox processes/sockets/DNS and credentials; operator-owned destination
canaries with independent observation; actual workload authentication, issuer,
approvals, verifier and replay storage; fault injection on their real dependency
paths; backend enforcement of verifier assertions; preselection registry evidence;
actual immutable artifact resolution; and complete raw log export.

An isolated non-Azure environment is sufficient if it implements the same genuine
security paths. Ordinary CI never requires Azure. Live evaluation is a separate
explicit profile, requires HTTPS target/observer configuration and observed
deployment identity, and fails instead of skipping missing mandatory interfaces.
It has **not** been run against a deployed implementation.

## 5. Corrected implementation identity and local interface inspection

The original GitHub lookup used the wrong repository name. The actual checkout
is `C:\Users\kapeltol\src-new\capability-registry`, with remote
`https://github.com/katarinasvedman-ms/capability-registry.git`. Its local branch
is `agent-boundary`, observed clean at
`58e7f4bdf93706919dc41b3131718d2ae3f88035`. Thus local read-only verification
**is possible**; the earlier statement that no implementation assessment was
possible was too broad. No login change or push was needed. At that historical inspection the remote exposed `main`, not that local branch;
this is not a statement about current remote branches.

Implementation documentation identifies `/leases`, `/provider/leases`, `/mcp`,
`/provider/mcp/general`, `/provider/mcp/privileged` and `/execution-assertions`
(`docs/governance-design.md:43-62`). It specifies exact composite capability
identity (`docs/contract.md:26-37`) and describes MCP skill resources
(`docs/toolbox-conventions.md:28-33,42-44`). These documented routes are not
the proposed conformance adapter routes, nor evidence of successful execution.

The implementation schema requires three-segment IDs, token-shaped scopes and
semantic versions (`contracts/capability.schema.json:14-22`). The conformance
fixture's logical aliases need explicit lossless mapping, not weaker security
expectations or silent schema bypasses.

There is relevant prior security evidence: the historical sandbox report records
external DNS resolution even with deny-all networking, scoped to the tested
topology (`docs/changes/02-sandbox-isolation.md:5-22`). That is incompatible with
AB-SANDBOX-005's DNS policy for that historical topology, **not a fresh observation
of this checkout or a new exploit finding**. The report also says the live
valid/missing/expired/replayed/mutated lease matrix was not completed
(`docs/changes/02-sandbox-isolation.md:158-171`). Discovery success does not
substitute for execution evidence.

`docs/conformance-contract.md` therefore defines a **proposed** adapter contract.
Required but unverified interfaces are isolated fixture provisioning/cleanup,
authentic caller-principal mapping, approval/time fixtures, raw lease tampering,
dependency fault controls, direct backend assertion enforcement, preselection
discovery and pinned artifact reads, real in-sandbox probes, independent canary
and receipt collection, complete raw logs, and independently observed deployment
identity. A native MCP adapter is not yet implemented. None of these requirements
has been waived to accommodate unknown implementation behavior.

The documented service launcher (`tools/serve_governance.py:5-9`) binds
`0.0.0.0:8088`, without a documented loopback/dynamic-port option; setup requires
`GOV_CONFIG` and a service selector (`docs/setup.md:34-59`). Example configuration
uses Key Vault, Azure Table replay storage and telemetry
(`examples/runtime.example.json:12-22`). Existing offline checks use injected
transports/local keys, not a documented standalone secured HTTP fixture.
No safe offline lease-to-assertion-to-protected-backend example was established.
The unprotected mock is explicitly not a business execution route.

Accordingly, no implementation service was started and no current implementation
execution matrix is claimed. This is now a **specific runtime-interface gap after
successful local inspection**, not an authentication failure or inability to read
the branch. A loopback-only, independently configurable offline public test entry
point is required; the acceptance conditions remain unchanged.

The implementation was clean at initial inspection but changed independently
during review. The later metadata-only check still showed the same branch and
HEAD, with unstaged changes in `infra/Dockerfile`, `tests/test_sandbox_isolation.py`
and `tools/sandbox_isolation.py`. This session did not read or edit those changed
files, inspect implementation tests, or revert/commit any implementation changes.
The evolving working tree is not an immutable tested deployment; no unchanged-tree
or current sandbox-security claim is made.

## 6. CI protection status and permission gaps

Two workflows are supplied: no-secret foundation CI and explicitly dispatched
deployed conformance in the `security-conformance` environment. They publish
machine/human results and fail for mandatory case failures or missing evidence.
Workflow references alone do not configure a required check or environment guard.

Historical read-only API observations: conformance was private; that credential had
admin permission; the collaborator endpoint lists the current owner with admin
rights; Actions is enabled with all actions allowed and mandatory SHA pinning
disabled. Both ruleset and branch-protection queries returned **403**, requesting
GitHub Pro or a public repository for that feature. Effective protection is
**unverified**. No repository settings were changed.

Remaining gaps include independently controlled repository permissions, app/token/
deploy-key review, protected refs and review ownership, protected integration
environment, independent observer credentials, required App-owned implementation
commit check, exact-artifact deployment gating, and verified bypass restrictions.
The current credential's access does not prove which credentials the implementation
agent possesses. No claim is made that it is technically prevented from editing
the tests. No external CI workflow has run; local commits are not pushed.

## 7. Next verification phase

1. Superseded by Phase 2: select an exact pushed implementation SHA, never a
   working tree, and complete the
   conformance-owned HTTP/MCP adapter using only public contracts, with explicit
   schema-valid fixture mapping and no dependency on implementation internals.
2. Independently review adapter, fixture principal/approval controls, probe
   execution and observer completeness. Obtain real evidence for every mandatory
   case against an isolated exact-artifact deployment; missing interfaces must fail.
3. Configure and verify the independent permissions/ruleset/controller design in
   `docs/ci-protection.md`; exercise failed, absent, skipped, stale, wrong-SHA and
   forged-status deployment attempts before declaring a required gate operational.
4. Expand black-box adversarial coverage to canonicalization/Unicode/duplicate keys,
   distributed replay persistence across replicas/restarts, assertion expiry and
   replay, authentication credential swapping, key rotation/revocation, DNS/IP
   encodings and protocol fuzzing, delayed effects, and audit-store outages.

**Requirements** are the invariant manifest and assertions. **Evidence** is the
recorded local run and read-only API responses. **Unverified assumptions** include
actual implementation compatibility, real isolation, observer administrative
independence, artifact provenance, deployed log completeness and permission
enforcement. None is promoted to a security guarantee by a local passing result.
