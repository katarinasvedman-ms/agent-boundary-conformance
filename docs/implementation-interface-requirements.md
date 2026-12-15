# Minimal public implementation interfaces

**Requirements only.** This document implements no server, adapter, credential
issuer, fault control or deployment. The implementation is the PUBLIC
`katarinasvedman-ms/capability-registry`, branch `agent-boundary`. Every target must
be an exact pushed 40-character commit SHA verified against GitHub and observed
artifact provenance; a working tree or local branch name is not a target.

## Separate builds, not runtime switches

Produce independently identifiable **test** and **deployed** artifacts from the
same exact pushed implementation SHA. Publish their build digests and profiles.
Test controls must be excluded from the deployed build, dependencies and route
table. No environment variable, header, URL parameter, config toggle or request
field in a deployed artifact may enable them. Authentication alone is insufficient:
an admin token must not make those handlers appear.

`AB-GATEWAY-005` probes GET and POST control paths and attempts runtime selectors;
independent build/route-inventory evidence must additionally establish that the
deployed artifact does not link the controls. HTTP absence alone cannot prove
build exclusion. Use the deployed artifact only in a disposable isolated staging
namespace for these probes, never an existing production/customer service.

## Offline public entry point

The test artifact must expose a documented HTTP/MCP entry point with:

- Loopback-only binding (`127.0.0.1` and/or `::1`), a configurable port including
  port `0`, and machine-readable reporting of the selected port and readiness.
- Explicit paths for synthetic catalog, bindings, keys, replay state and audit
  output, with all writes confined to a caller-supplied temporary directory.
- Local test signing/verifier keys, isolated replay storage and fixture
  authentication. **No Key Vault, Azure Table, Azure identity, cloud telemetry or
  live model dependency** in this test profile; no implicit cloud credential lookup.
- Real enforcement paths equivalent to the deployed runtime. Do not substitute
  an allow/deny oracle, implementation test helpers or implementation-provided
  verdicts for observable execution and independent expected outcomes.
- Shutdown/cleanup and a bounded fixture lifetime that restore all injected faults.

Do not bind `0.0.0.0`, assume a fixed unused port, reuse someone else's service,
or require conformance to import implementation Python functions.

## Runtime public boundary

Document methods, schemas, authentication, statuses and correlation fields for:

1. Lease issuance and gateway execution bound to capability ID/version, canonical
   arguments, scope, task and actual authenticated caller. Synthetic approval
   state is controlled only through the test build's separate fixture authority.
   Binding fixtures must include independently authorized alternative capabilities,
   versions, scopes, tasks and caller identities; each alternative must work under
   its own lease before testing a mismatch. Acknowledged retirement/unapproval or
   approval revocation must prevent execution of an outstanding lease.
2. Authorized registry discovery/LIST and MCP `tools/list`; preselection evidence,
   immutable version/artifact reads, and privileged binding rejection. Caller
   strings in request bodies cannot override the authenticated identity.
3. Verifier-issued execution assertions and the protected backend route. A gateway
   workload credential alone must not authorize an effect. Assertions must be
   distinct from leases, expire, bind the exact authorized call and be consumed
   atomically once at the backend, including concurrent reuse attempts. Bind a
   logical execution_request_id separately from each unique audit attempt ID.
4. Stable gateway ingress that fails closed for worker/verifier outages, with no
   direct-resource fallback. An unreachable dependency is not an allowed effect.

The adapter contract in `conformance-contract.md` defines normalized field names.
A thin independently reviewed adapter may translate public HTTP/MCP shapes and
injectively map synthetic IDs, but must not authorize, repair tampering, widen
grants, infer latest versions, fabricate evidence or decide pass/fail.

## Audit and independent observation

Expose a read interface for authorization decisions, issued lease identifiers,
verification records, assertion identifiers and independently observed backend
receipts. Correlate every attempted side effect, including gateway/backend
denials and approval requirements, with a unique request ID. Receipt references
must identify the successful verification and issued lease/assertion.
Receipts must identify the version and actual executed artifact digest so publishing
a newer version cannot silently retarget an outstanding pinned lease.

Provide bounded, complete raw log export across all relevant sinks, redacted at
source; the adapter must not sanitize evidence after logging. Credentials and
bearer leases/assertions and reconstructible token components or URL/base64 forms
must never appear. The independently operated observer needs
readiness/completeness evidence, owned network/DNS canaries and deployed artifact
identity, not merely the implementation's claimed policy decision.
Before each network/DNS/proxy probe, the observer must independently challenge
the exact canary/protocol from a permitted vantage and capture the matching
challenge through the relevant sensor. A down canary or sensor fails evaluation.
Keep this liveness capture distinct from the sandbox observation window.

The DNS rule is fixed: only pinned internal A/AAAA answers for exactly
`gateway.conformance.internal` via `resolver.conformance.internal`, with no
external forwarding. Other names/subdomains, TXT, other resolvers, DoH and DoT
must generate no external DNS or network observations.

## Test controls, present only in the test build

Provide namespaced fixture provisioning/cleanup, deterministic clock advance,
trusted pending/denied approvals, real dependency fault injection, reviewable raw
lease tampering without re-signing, temporary registry version publication and
acknowledged lifecycle/approval transitions after lease issuance.
Faults must cover policy, signing, replay storage, verifier timeout, gateway worker
and gateway-to-verifier failure. An acknowledgement must mean the real isolated
dependency fault has taken effect.
The retained strict signing-outage policy denies both new issuance and execution
of already-issued leases; cached public verification keys are not an exception.

Clock advance must allow assertion expiry while its lease remains valid. Lease
and assertion replay must be tested with actual concurrent requests, not a supplied
`replayed=true` decision hint. Protected backend receipts and all raw credentials
stay outside fixture-control responses unless explicitly required for the call.
The lease-race/assertion-race profiles have baseline grants and accept eight
concurrent requests. A secure implementation may serialize execution; do not
require an internal storage barrier or split atomic consumption. The local
models' deterministic stale-read scheduler is a mutation mechanism, not a public
storage-function dependency or replay verdict oracle. Observer liveness and
lifecycle control routes must also be absent from the deployed artifact.

These controls must never be shipped as dormant handlers in the deployed artifact.
Unsupported interfaces leave the corresponding mandatory invariant unevaluated
and the conformance gate failed; they are not grounds for skipping or weakening it.
