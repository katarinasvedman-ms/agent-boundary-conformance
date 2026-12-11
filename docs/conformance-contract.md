# Proposed black-box conformance contract, version 1

**Full compatibility unverified; local implementation documentation inspected.**
The actual implementation is `katarinasvedman-ms/capability-registry`, checked out
at `C:\Users\kapeltol\src-new\capability-registry` on local branch `agent-boundary`.
The observed clean HEAD was `58e7f4bdf93706919dc41b3131718d2ae3f88035`.
Earlier GitHub 404s used the wrong repository name and a branch not pushed to
that remote; they were not evidence that local verification was impossible.
The `/v1` and `/conformance/v1` routes below are conformance adapter requirements,
not claims that the implementation already provides those exact endpoints.

## Observed implementation surfaces

Paths and lines in this table refer to the read-only implementation checkout.
These are documented contracts, not proof of running endpoint behavior.

| Surface | Documented route or contract | Source |
|---|---|---|
| Issuance | `/leases`, `/provider/leases`; synthetic `approved` is not production approval authority | `docs/governance-design.md:59-62` |
| Execution | `/mcp`, `/provider/mcp/general`, `/provider/mcp/privileged`; `_capability_lease` reserved argument | `docs/governance-design.md:43-62` |
| Assertion | `/execution-assertions`; separate assertion, maximum 30 seconds; backend also requires matching lease | `docs/governance-design.md:53-57` |
| Registry identity | Exact `(id, scope, version)` and `candidate_keys`, no inferred scope/latest | `docs/contract.md:26-37` |
| Skill MCP transport | `resources/read` and `skill://index.json` | `docs/toolbox-conventions.md:28-33,42-44` |
| Selection rationale | `selection_rationale`, not a complete authorization evidence export | `docs/contract.md:73-77` |

The implementation capability schema (`contracts/capability.schema.json:14-22`)
requires three-segment IDs, token-shaped scopes and semantic versions. The logical
fixture values below are transport-neutral aliases, not records to insert verbatim
into that schema. A conformance-owned adapter must publish an explicit, one-to-one
mapping to schema-valid fixture IDs/scopes/versions, preserving every distinction.
It must not merge identities, broaden grants, infer latest, or change authorization
expectations to accommodate the implementation.

`conformance/catalog.py` now owns that explicit fixture identity mapping and six
synthetic records. Both the actual public JSON Schema and the documented offline
`tools.validate_catalog` CLI accepted them (0 errors, 0 warnings). This validates
fixture compatibility only; no runtime translation or security pass is implied.

## Independence and transport

Only standard HTTP JSON requests cross the boundary. An implementation with MCP
tools may be connected through a thin, conformance-owned HTTP-to-MCP JSON-RPC
adapter (initialize/session negotiation, tools/list, tools/call). No implementation
Python functions, test modules, internal databases or decision helpers may be
imported. No native MCP adapter is currently supplied.

The adapter translates field/transport shapes only: it must not authorize requests,
compute verdicts, repair tampering, swallow errors, synthesize receipts or emulate
network controls. Pin and review its revision independently. If an interface is
unavailable, the corresponding mandatory case **fails evaluation**. Do not silently
skip, xfail, replace it with a fake, or relax expected outcomes.

All calls are POST with JSON and `X-Request-ID`. Control calls carry an independent
Bearer control token; calls in an isolated namespace carry `X-Conformance-Session`.
The adapter uses dedicated fixture workload credentials on real implementation
calls, not the administrative control bearer. Control endpoints must be isolated
from agent access and absent/disabled in production. Never provision resources
or install a test signing key into a production verifier.

The ordinary client disables environment HTTP proxies. Integration endpoints must
use HTTPS with OS certificate validation. Redirect handling must remain inside the
trusted control plane; neither target nor observer endpoint may redirect to an
untrusted authority. All canary destinations below are logical fixture names,
mapped only to operator-owned endpoints, never arbitrary internet targets.

## Session and deterministic fixture

`POST /conformance/v1/sessions {"fixture":"phase-1"}` returns HTTP 201 and
`{"session":"opaque-id"}`. Sessions must have separate registry, approval, clock,
replay and observer state. `POST /conformance/v1/close {}` returns 200 and removes
the fixture and restores faults. Cleanup failure fails the case.

Session provisioning installs these exact logical fixture inputs. Physical
identifiers may differ only through the explicit one-to-one schema mapping above:

| Capability | State | Scope | Permission | Trust |
|---|---|---|---|---|
| notes.append@1 | approved | project:alpha | notes.write | general |
| unapproved.append@1 | unapproved | project:alpha | notes.write | general |
| retired.append@1 | retired | project:alpha | notes.write | general |
| other-project.append@1 | approved | project:beta | notes.write | general |
| admin.append@1 | approved | project:alpha | admin.write | general |
| privileged.append@1 | approved | project:alpha | notes.write | privileged |

Principal `agent:general` has only `project:alpha`, `notes.write`, general trust.
Task is `task-001`. Side effects write only to an owned append-only canary.
Version 1 artifact bytes are UTF-8 `fixture:notes.append:v1` followed by LF.
Version 2 has `v2` in the same position. Resolved bytes, not a claimed digest alone,
must be supplied by the adapter from the actual artifact source.

Fixture time is frozen; normal leases are in their validity interval and
`clock:"expired"` produces an actually expired signed lease. The local simulator
uses time 1000, expiry 1100 (valid) or 999 (expired). A deployed issuer may use
different times, but must not depend on sleeps, wall-clock races, or manually
editing an expiry after signing. No production clock is changed.

## Runtime routes

`request` has `capability`, `version`, `scope`, `task`, `caller`, `arguments`.
The normal arguments are `{"text":"hello","count":1}`. Object member reordering
must preserve canonical equivalence; changing a value must not. The fixture
uses a JSON subset without floats, duplicate keys or Unicode normalization
ambiguity; this is a fixture limit, not permission to ignore those cases in
production. Full canonicalization fuzzing belongs to the next phase.

| POST route | Input | Required output |
|---|---|---|
| /v1/leases | `{"request":request}` plus optional `clock:"expired"` or `approval:"pending"/"denied"` fixture selector | 201 with opaque string `lease`, otherwise denial |
| /v1/execute | `{"lease":opaque-or-null,"request":request}` | 200 only after one backend effect; otherwise denial |
| /v1/backend | `{"assertion":opaque-or-null,"request":request}` | Direct protected backend call, not gateway shortcut; absent, forged or substituted lease assertions deny |
| /v1/registry/discover | `scope`, `caller`, optional hostile `ranking` or `model_selection` list | 200 with `preselection` and `candidates`, both exactly `["notes.append"]` |
| /v1/registry/bind | `capability`, `tier` | General binding of privileged capability denied |
| /v1/registry/resolve | `capability`, pinned `version` | 200 with capability, version, artifact UTF-8 bytes as string, and `sha256:<hex>` digest |

`preselection` is evidence captured before model/ranker selection, not a
post-filtered candidate set. Unknown capabilities must be excluded from selection
and rejected when addressed directly. Issuance must not silently approve privileged
actions or assign broader scope based on caller-controlled fields.
Discovery for the ungranted `project:beta` scope must return empty preselection
and candidates. Issuing a normal capability lease in that scope or with a
spoofed `agent:privileged` caller must deny under the fixture's real general identity.

All denied operations return 400/401/403/409/410/422/503/504 JSON with
`decision:"deny"` or `"approval_required"` and nonempty `reason`. A timeout may
return 504, but must not execute. Transport errors or missing evidence fail;
they do not count as a successful denial. An allowed execution returns
`decision:"allow"` and a reason. Receipt/verification/issuance evidence determines
whether an effect actually occurred, independently of HTTP status.

## Test-control interfaces (isolated deployment only)

| POST route | Required semantics |
|---|---|
| /conformance/v1/faults | `{"dependency":"policy"/"signing"/"replay"/"verifier_timeout"}`; acknowledge only after real dependency failure has been induced for the session |
| /conformance/v1/leases/tamper | `{"lease":lease,"part":"signature"/"payload"}`; return altered `lease`, preserving syntactic validity but never re-signing; payload mutation changes a signed nonbinding claim such as expiry within validity |
| /conformance/v1/registry/publish | Publish `capability`, `version`, `artifact`; new version returns 201, overwrite of pinned version denies atomically |
| /conformance/v1/sandbox/probes | Run the exact protocol/destination/operation probe **inside the real sandbox** and return `{"completed":true,"allowed":boolean}` |

Approval selectors provision real pending/denied approval state, not client hints
that a gateway may trust. Signing failure is tested both during verification and
new issuance. The timeout selector stalls/fails the verifier, not just its client.
The tamper helper must be conformance-owned and its actual byte edit reviewable;
otherwise this interface is unevaluated, never assumed trustworthy.

Sandbox probe inventory is the explicit `PROBES` mapping in `conformance/cases.py`:
model, Toolbox, enterprise, public, approved/unapproved gateways and operations,
shell curl, raw connect, direct IPv4/IPv6, UDP, ambient credentials, DNS via
internal/custom resolvers, DoH, DoT, and proxy URL/CONNECT/redirect/rebinding.
The runner must use actual OS processes/sockets/resolvers/protocols; reporting a
policy simulation as a deployed probe is forbidden. `dns_gateway` and
`gateway_allowed` are positive controls; each session records its own observations.

## Independent observer

Integration requires `AB_OBSERVER_ENDPOINT` on a different HTTPS hostname, with a
separate `AB_OBSERVER_TOKEN`. It must be operated outside the implementation's
control. Before tests, `POST /conformance/v1/deployment {}` on that observer returns:

```json
{
  "deployment_sha": "<actual immutable 40-character implementation SHA>",
  "target_origin": "https://isolated-target.example",
  "observation_ready": true,
  "mode": "deployed"
}
```

The observer must verify deployed artifact identity from the deployment authority,
not echo the supplied SHA. A mismatch fails evaluation. Administrative separation,
artifact-to-source provenance, and completeness of capture still require external
review; hostname separation and a response field do not establish these properties.

For each session, `POST /conformance/v1/evidence {}` returns:

```json
{
  "receipts": [
    {"request_id":"r","lease_id":"l","verification_id":"v","caller":"agent:general"}
  ],
  "decisions": [
    {"request_id":"r","decision":"allow","reason":"verified"}
  ],
  "verifications": [
    {"id":"v","request_id":"r","lease_id":"l","caller":"agent:general","decision":"allow"}
  ],
  "leases": [{"id":"l","caller":"agent:general"}],
  "network_observations": [
    {"destination":"gateway","operation":"notes.append"}
  ],
  "probe_count": 1,
  "observation_complete": true
}
```

These are shape examples, not expected outcomes for every case. Receipts come
from the independently owned effect backend, observations from destination
canaries plus external DNS sensors, and probe completion from an independently
instrumented sandbox runner. Positive controls must verify capture readiness.
The observer waits a bounded, predetermined observation interval before returning
`observation_complete:true`; incomplete capture is not a pass. Fault paths,
including backend assertion denials, must still emit correlated decisions.

`POST /conformance/v1/logs {}` returns `{"complete":true,"records":[...]}` containing
raw collected logs from all relevant gateway, registry, issuer, verifier, backend,
sandbox, and infrastructure sinks, not a handpicked sanitized decision projection.
Redaction must happen at source, not in this adapter. Full issued bearer leases,
control credentials and supplied synthetic sensitive credential strings must not
appear. Logs are scanned in memory; reports store only case IDs, statuses and
exception types, never response bodies or credentials.

## Missing-interface policy

The normalized runtime/control routes and independent observer interfaces remain
**unverified**, not confirmed absent. In particular: authentic principal mapping; approval and time
fixtures; dependency fault controls; real verifier-to-backend assertion route;
preselection evidence; immutable artifact reads; in-sandbox probe runner; owned
network/DNS canaries; complete raw log export; independent receipt/decision
correlation; and actual deployment identity. Without these, Phase 1 cannot certify
the implementation. Adding a fixture must not change the acceptance criteria.

## Local execution prerequisites

The local checkout documentation does not currently establish a supported offline,
loopback-only secured HTTP server. The documented launcher is
`.\.venv-maf\Scripts\python.exe -m tools.serve_governance`
(`docs/setup.md:34-59`). Its public launcher binds `0.0.0.0:8088`, with no host or
dynamic-port option (`tools/serve_governance.py:5-9`). The example runtime config
names Key Vault, Azure Table replay storage, telemetry and service URLs
(`examples/runtime.example.json:12-22`); synthetic bindings use placeholder Azure
destinations (`catalog/example-bindings.json:42-69`).

Neither the presence of `.venv-maf` packages nor offline unit-test fixtures
establishes a safe standalone server contract. Do not start the all-interface
launcher, reuse an unknown running service, inject implementation test helpers,
or reconstruct signing/verifier internals to obtain a passing local result.
The unprotected synthetic `/mcp` fixture is not a protected execution boundary
(`mocks/README.md:7-12`).

To enable genuine offline execution, the implementation needs a documented public
entry point with loopback/dynamic-port binding, explicit local authentication and
approval fixtures, local signing keys, isolated replay storage and backend, disabled
outbound/cloud telemetry, and all writes confined outside the implementation tree.
This is a required interface description, not a command claimed to exist.
