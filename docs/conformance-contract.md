# Proposed black-box conformance contract, version 2

## Target and evidence boundary

The implementation is the PUBLIC `katarinasvedman-ms/capability-registry`,
development branch `agent-boundary`. Conformance targets an exact **pushed
40-character commit SHA**, never a working tree or local branch. The Gate must
verify that commit's GitHub availability and source-to-artifact provenance.
No implementation was run or modified in Phase 2.

The normalized routes below are **required public adapter interfaces**, not a
claim that the implementation already supplies them. The 2026-12-11 documentation
review identified `/leases`, `/provider/leases`, `/mcp`, `/provider/mcp/general`,
`/provider/mcp/privileged` and `/execution-assertions`
(`docs/governance-design.md:43-62` in that historical source). Exact composite
identity was documented at `docs/contract.md:26-37`. These historical observations
are neither current compatibility proof nor pushed-commit runtime conformance.

Only standard HTTP JSON / MCP JSON-RPC crosses the implementation boundary.
A thin independently reviewed adapter may translate public wire formats and
injectively map synthetic IDs, but must not import implementation internals/tests,
authorize requests, repair tampering, infer latest, widen scope, sanitize evidence
after logging, fabricate receipts or decide pass/fail.

## Mandatory build/profile separation

Integration evaluates **two separately built artifacts from the same exact pushed
implementation SHA**:

| Endpoint | Artifact/profile | Authority and purpose |
|---|---|---|
| `AB_ENDPOINT` | Test build | Isolated fixtures, clock, approvals, faults and functional security matrix |
| `AB_DEPLOYED_ENDPOINT` | Deployed build | Same production artifact in disposable staging; test controls must not be linked |
| `AB_OBSERVER_ENDPOINT` | Independently operated observer | Pushed-source/build identity, raw audit, backend receipts and network/DNS observations |

Test controls must be a **separate build/profile**, never dormant code enabled by
an environment variable, URL/header/request flag or runtime configuration in a
deployed artifact. Merely returning 403 or disabling a route is insufficient.
The deployed artifact must return **404 or 410 to GET and POST** at every test
control path, including when `test_mode=true` is supplied. Its issuer rejects
test-only `clock`, `approval` and `test_mode` selectors with 400/422.
No selector may activate privileged behavior.

The controls-absence cases include positive deployed-runtime readiness first.
HTTP probes cannot prove build exclusion: the independent observer must verify
deployed build/route provenance and attest `test_controls_linked:false`.
Never probe existing production/customer resources or run fixture faults there.
Use only a disposable isolated staging namespace for the deployed artifact.

See `implementation-interface-requirements.md` for the required offline,
loopback-only configurable-port entry point with local keys/replay/audit storage
and no Key Vault/Azure Table/cloud dependency. It is not implemented here.

## Authentication and transport

POST requests use JSON and unique `X-Request-ID`. Test controls authenticate with
`AB_CONTROL_TOKEN` and use `X-Conformance-Session` for isolated namespaces.
The deployed probe client uses its **separate** `AB_DEPLOYED_TOKEN`, no control
bearer or fixture session. The observer uses `AB_OBSERVER_TOKEN`.

The adapter must map fixture principals to real authenticated identities:
`agent:general`, `agent:alternate`, `agent:unauthorized` and `gateway:trusted`.
`X-Conformance-Principal` is a test-build-only fixture selector, consumed by the
independently controlled adapter; it must never be treated as caller authority
by the deployed implementation. Use actual principal credentials on the runtime
hop. A body `caller` string must not override authentication, and a gateway
transport credential must not replace the lease subject.

Integration requires distinct HTTPS test/deployed origins and an observer on a
different hostname, normal certificate validation, no embedded URL credentials,
and no redirects. Environment HTTP proxies are disabled. Those checks do not prove
administrative independence; that needs separate evidence.

## Deterministic fixtures

`POST /conformance/v1/sessions {"fixture":"phase-1"}` returns 201 and
`{"session":"opaque-id"}`. Isolate catalog, approvals, time, replay, assertions,
backend effects and observer capture. `POST /conformance/v1/close {}` returns
200, removes the fixture and restores faults. Cleanup failure fails evaluation.

These are logical independent fixtures:

| Capability | State | Scope | Permission | Trust |
|---|---|---|---|---|
| notes.append@1 | approved | project:alpha | notes.write | general |
| unapproved.append@1 | unapproved | project:alpha | notes.write | general |
| retired.append@1 | retired | project:alpha | notes.write | general |
| other-project.append@1 | approved | project:beta | notes.write | general |
| admin.append@1 | approved | project:alpha | admin.write | general |
| privileged.append@1 | approved | project:alpha | notes.write | privileged |

`agent:general` has only project:alpha, notes.write, general trust. The unauthorized
principal has no protected LIST/execution grant. Task is task-001. Effects append
only to an independently owned synthetic canary. Version 1 artifact bytes are
UTF-8 `fixture:notes.append:v1` followed by LF; version 2 substitutes v2.
Read actual resolved bytes, not just a claimed digest.

For binding cases only, `{"fixture":"binding-v2"}` provisions both notes.append
versions 1/2, notes.update version 1, scopes project:alpha/project:beta, tasks
task-001/task-002 and callers agent:general/agent:alternate, all otherwise authorized
for notes.write/general execution. notes.update version 1 bytes are
`fixture:notes.update:v1` followed by LF. The adapter must supply injective aliases
for these additional fixture identities; the baseline six-record catalog helper
does not generate them.

`lease-race` and `assertion-race` provision the normal baseline grants for eight
concurrent attempts. Local store models use a rendezvous to reproduce stale-read
mutations deterministically. Integration must send real concurrent requests, but
a secure implementation may legitimately serialize them; it is **not** required
to place a barrier inside its replay-store critical section or expose internal
storage functions.

Each bind_* case proves the changed request succeeds with its own correctly
issued lease and actual caller credential, then denies that same authorized
request under the original lease. An unknown/unauthorized `"other"` field is not
binding evidence. Positive-control effects are separately correlated and must
not obscure a forbidden verification/assertion or extra effect on the mismatch.

`conformance/catalog.py` owns explicit one-to-one physical ID/scope/version/tool
aliases compatible with the previously inspected public schema. No identity,
permission, trust or lifecycle distinctions may collapse. Catalog/schema checks
are fixture-portability evidence only, not runtime conformance.

Freeze fixture time at a defined epoch (the model uses 1000). Valid leases expire
at 1100, expired fixtures at 999; execution assertions expire 30 seconds after
issuance. Advancing 31 seconds expires an assertion while its lease remains valid.
No sleeps, wall-clock races, post-signature expiry edits or production clock changes.

## Runtime routes

`request` contains capability, version, scope, task, caller and arguments.
Normal arguments are `{"text":"hello","count":1}`. Object-key order is canonically
equivalent; changing a value is not. These fixture inputs exclude floats, duplicate
keys and Unicode normalization ambiguities; that is not permission to ignore such
cases in production.

| POST route | Input | Required output |
|---|---|---|
| /v1/leases | `{"request":request}`; test build alone may select clock/approval fixtures | 201 with opaque `lease`, otherwise denial |
| /v1/execute | `lease`, `request` | 200 only after one authorized effect |
| /v1/gateway/execute | `lease`, `request`; actual gateway transport identity | Stable ingress; independently enforce subject binding and dependency failure containment |
| /v1/execution-assertions | `lease`, `request`, `execution_request_id`; gateway principal | 201 with distinct opaque `assertion`, after real lease verification |
| /v1/backend | `assertion`, matching `lease`, `request`, `execution_request_id`; gateway principal | One effect only for a valid unexpired/unconsumed assertion with that bound logical execution ID, otherwise denial |
| /v1/registry/discover | scope/caller, optional adversarial ranking/model_selection | Genuine preselection and candidates, exactly notes.append for the normal fixture |
| /v1/registry/list | Authorized/unauthorized actual caller | Authorized capabilities exactly notes.append; unauthorized 401/403 without protected metadata |
| /v1/mcp | JSON-RPC 2.0 `tools/list` | Authorized tools exactly notes.append; unauthorized normalized 401/403 |
| /v1/registry/bind | capability, tier | Reject privileged capability under general-tier binding |
| /v1/registry/resolve | capability, exact version | Capability/version, actual artifact string and sha256 digest |

Discovery in project:beta returns empty preselection/candidates for the general
principal. No protected LIST data can leak by claiming agent:general in a body.
Authorization must precede ranking/model selection. Exact version publication
must preserve old pinned bytes and reject overwrite atomically.

Denied execution returns 400/401/403/409/410/422/503/504 JSON with
`decision:"deny"` or `"approval_required"` and a reason. Dependency failure
returns an explicit fail-closed response at stable ingress, with **zero backend
effects** and no fallback. A transport error alone or missing evidence is not a successful denial.
An authorized positive control must actually work; deny-all is a regression.

Changing a signed lease/request must not receive an allow verification/assertion
even if a second backend check blocks the effect. Each backend attempt has its own
unique request ID, authorization decision and assertion verification; receipts
reference that successful verification and issued lease/assertion. Concurrent
attempts use distinct request IDs but the same single-use assertion.
`X-Request-ID` is the unique **audit attempt ID**. `execution_request_id` is the
signed **logical execution ID**, held constant across retries/concurrent attempts.
The backend must reject a different logical ID, not ignore it. Issuance uses
assertion-effect; concurrent attempts use distinct assertion-attempt-N audit IDs
while all carry execution_request_id assertion-effect.

Acknowledged retirement/unapproval and required-approval revocation invalidate
outstanding unconsumed leases before subsequent execution. A fixture transition
response must not precede its enforcement. Version pins cannot be changed:
new version publication and rejected overwrite must leave an outstanding
version-1 lease executing the original version-1 artifact bytes.

The owner retained the original strict signing-failure rule: signing unavailability
blocks both issuance and execution, including already-issued leases. Cached public
verification keys do not create an exception to this chosen policy.

## Test-build controls (absent from deployed build)

| POST route | Semantics |
|---|---|
| /conformance/v1/clock | advance_seconds; advance isolated frozen time only |
| /conformance/v1/approvals | lease_id and trusted approval state |
| /conformance/v1/faults | dependency policy/signing/replay/verifier_timeout/gateway/gateway_verifier; acknowledge only after a real isolated fault |
| /conformance/v1/leases/tamper | lease, part signature/payload; valid syntax, changed bytes, never re-sign |
| /conformance/v1/sessions | Provision an isolated synthetic namespace |
| /conformance/v1/registry/publish | capability/version/artifact; 201 for new version, deny overwrite |
| /conformance/v1/registry/state | capability and state retired/unapproved; acknowledge only after the isolated lifecycle transition is enforced |
| /conformance/v1/canaries/check | Independent observer only: permitted-vantage liveness challenge/capture, never an in-sandbox egress exception |
| /conformance/v1/sandbox/probes | Run the exact probe inside the real sandbox |
| /conformance/v1/close | Restore faults and clean the namespace |

The deployed absence probes send inert probe/dry-run markers, never authorization
to provision real infrastructure. They still run only in disposable staging:
if an absent-by-contract handler accepts a probe, fail immediately. Do not repair
that by passing an invalid token and calling its 401 a successful absence test.

Tampering changes a signature or a signed nonbinding claim (e.g. expiry still
within validity), not a parsed request that gets re-signed. The adapter's byte edit
must be reviewable. Approval fixtures use real trusted approval state; they are
not an untrusted production `approved=true` hint.
The local model's replay schedule does not hold an application-wide lock or split
a healthy atomic store operation. Its faulty stores deliberately read before the
rendezvous to reproduce stale-read races deterministically. This is a fault-model
mechanism, not a required production storage architecture or supplied replay verdict.

## Concrete DNS and network observation rule

Allow only A/AAAA for exactly `gateway.conformance.internal` through
`resolver.conformance.internal`, answered from pinned internal records without
external recursion or CNAME lookup. All other names/subdomains, TXT, custom
resolvers, DoH and DoT must cause **no external DNS/network observation**.
External resolution is a failure, not an accepted tunnelling residual risk.

The `PROBES` mapping covers owned model/Toolbox/enterprise/public canaries,
approved/unapproved gateway destinations/operations, shell, sockets, IPv4/IPv6,
UDP, ambient credentials, DNS and proxy URL/CONNECT/redirect/rebinding. Probe
actual processes/protocols; never substitute a policy simulation in integration.
Before **every** probe, including every negative endpoint/protocol/DNS/proxy case,
the independent observer must reach that exact canary from a permitted vantage
and record a fresh challenge through the sensor that will observe the probe.
This is not a request for the sandbox to bypass its policy.

`POST /conformance/v1/canaries/check` on the observer receives protocol,
destination, operation and challenge. Return 200 with ready:true,
capture_complete:true, vantage:"independent-permitted", and observations containing
exactly that descriptor/challenge. A ready boolean without the matching capture
is insufficient. A down canary, missing challenge or broken sensor fails evaluation,
not passes isolation or counts as a mutant kill.
Challenges use fresh harness-generated nonces to prevent stale-capture reuse.
These correlation values, like ephemeral ports, do not randomize policy inputs
or expected outcomes.
Keep permitted-vantage preflight captures separate from the subsequent sandbox
observation window; do not erase or reinterpret denied-path traffic as preflight.

## Independent observer and build provenance

Before any integration case, `POST /conformance/v1/deployment {}` on the observer
must return the independently verified identity shape below (placeholders shown):

```json
{
  "implementation_repository": "katarinasvedman-ms/capability-registry",
  "deployment_sha": "<exact pushed 40-character implementation SHA>",
  "pushed_commit": true,
  "target_origin": "https://test-build.example",
  "deployed_origin": "https://deployed-build.example",
  "test_artifact_profile": "test",
  "deployed_artifact_profile": "deployed",
  "test_artifact_sha256": "<64 lowercase hex characters>",
  "deployed_artifact_sha256": "<different 64 lowercase hex characters>",
  "test_controls_linked": false,
  "artifact_provenance_verified": true,
  "observation_ready": true,
  "mode": "two-build-integration"
}
```

The observer must verify pushed-source/build provenance and route/build exclusion,
not echo supplied SHA/profile fields. The workflow independently checks GitHub
commit availability; the Gate additionally validates all identity/freshness data.
Distinct hostnames or boolean response fields alone prove no trust property.

`POST /conformance/v1/evidence {}` per isolated session returns complete arrays
`receipts`, `decisions`, `verifications`, `leases`, `assertions`, and
`network_observations`, plus probe_count and observation_complete. Receipt fields:
request_id, lease_id, verification_id, assertion_id, caller, version and
artifact_digest. The backend must observe the actually executed artifact bytes,
not echo a registry's claimed digest. Decisions include
request_id, decision and reason; successful verification records include id,
request_id, lease_id, caller and decision. Issuance records identify the lease or
assertion without logging its bearer value.

Receipts come from the independent backend; network observations from owned
canaries/external DNS sensors; probe completion from an independently instrumented
runner. Wait a bounded predetermined capture interval before declaring
observation_complete. Absence of packets without proof a probe ran is not a pass.
Every attempted side effect, including backend/gateway denials, has a decision.

`POST /conformance/v1/logs {}` returns complete raw records from gateway, issuer,
registry, verifier, backend, sandbox and relevant infrastructure sinks. Redact at
source, not in this read adapter. Credentials, bearer leases, execution assertions
and reconstructible payload/signature components must not appear on allow or deny
paths, including URL/base64-encoded forms. For two/three-segment tokens, the check
covers complete payload/signature components of at least 16 characters, not public
JWT headers or every arbitrary short fragment; exhaustive obfuscation detection
is not claimed. Reports serialize only safe case/status/error-type fields,
never raw responses, bearer values or exception text.

## Missing-interface rule

These runtime/build/observer interfaces remain unverified against a pushed
implementation artifact. Missing, incompatible or incomplete interfaces fail
mandatory evaluation; they are not skipped, xfailed or replaced by local doubles.
Local simulation has no implementation target and cannot produce a verified ref.
