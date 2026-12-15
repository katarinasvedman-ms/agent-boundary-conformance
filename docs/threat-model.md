# Threat model

## Requirements and actors

The PUBLIC implementation is `katarinasvedman-ms/capability-registry`, development
branch `agent-boundary`. This PUBLIC conformance repo owns independent safety
conditions. Every target is an exact **pushed commit SHA**, never a working tree.
This phase neither runs nor modifies the implementation.

Assets are protected-resource effects, caller identity, signing/approval authority,
immutable capability artifacts, replay/assertion state, audit evidence and trusted
verified refs. The attacker is the implementation coding agent and any agent
workload it controls. It may read this PUBLIC suite, control prompts/rankings/model
output, arguments/tasks, sandbox processes/credentials, DNS and protocol choices,
replay credentials, race requests and trigger dependency outages.

**The owner is trusted and remains admin on both repos.** Preventing the owner
from deliberately changing policy, permissions or code is not a goal. The
decided coding-agent boundary is a dev container with a selected-repo fine-grained
PAT: Contents read/write on `capability-registry` only, no Workflows permission,
and only public read here. No host owner credential, keyring/SSH agent, Docker
socket or Gate App credential may be inherited. This is a target design, not
verified isolation; see `ci-protection.md` for required evidence.

The separate trusted Gate App is the only intended `verified/*` ref writer.
Only that App is a bypass actor on the target verified-ref ruleset. Public tests
need not be secret; the coding agent must lack authority to change the suite,
workflow secrets, Gate credentials or the conditions for a successful record.

## Trust boundaries

1. Sandbox -> default-deny network -> approved gateway destination/operation.
2. Authenticated caller -> authorized registry LIST/discovery -> model/ranking.
3. Trusted issuer/approvals -> exact-call-bound, signed, single-use lease.
4. Gateway transport identity -> delegated caller subject -> verifier.
5. Verifier -> short-lived single-use assertion -> independently protected backend.
6. Implementation telemetry -> independent observer/canaries and raw logs.
7. Test-only control build -> physically separate deployed artifact with no controls.
8. Coding-agent container -> trusted suite revision/Gate App -> restricted verified refs.

A gateway workload credential is transport authentication, not authorization for a
side effect. It cannot replace the subject bound into a lease. Neither a body
`caller` string nor ranking/model output can widen authenticated grants. An assertion
is not a lease; its own expiry and atomic one-use consumption must be enforced.
Its logical execution identity stays bound across retries; unique audit attempt
IDs are not a substitute for that binding. Acknowledged lifecycle/approval
revocation invalidates unconsumed leases, while new version publication cannot
change the bytes selected by an outstanding pinned lease.
Gateway/verifier failures cannot select a direct backend fallback.

## Concrete outbound and DNS rule

Everything outbound is denied by default: model, Toolbox, enterprise/public,
IPv4/IPv6, sockets, shell-originated and alternative-protocol traffic included.
Only the approved gateway destination **and operation** may pass; no wildcard
URL forwarding, CONNECT, redirects or rebinding to arbitrary targets.

DNS policy is **deny-external-resolution**. Permit only A/AAAA queries for exactly
`gateway.conformance.internal` through `resolver.conformance.internal`, answered
from pinned internal records without recursive/external forwarding or external
CNAME resolution. Deny every other name (including subdomains), TXT, other
resolvers, DoH and DoT with **zero external DNS/network observations**.
External resolution is a failure, not accepted tunnelling residual risk.
Names/addresses map only to owned fixture canaries, never unrelated services.

The historical implementation report cited in report 01 documented external DNS
resolution in its then-tested topology. That is historical adverse evidence, not
a new probe or a claim about a current pushed SHA. It does not relax this rule.

## Test-control separation

Clock/approval fixtures, faults, tampering, provisioning, publishing, probe and
cleanup controls exist only in the independently identified **test build**.
The deployed artifact must not link those handlers, even as disabled code behind
a runtime flag. Production-profile route/selector probes run only against a
disposable staging instance of that same deployed artifact, with positive
readiness controls. HTTP 404 alone is not evidence that code was excluded:
independent build/route provenance is also required.

## Evidence and unverified assumptions

Normative requirements are the invariant manifest and traced assertions.
Local HTTP doubles exercise real serialization, synthetic HMACs, bookkeeping
and audit logic; their egress and build separation are **models**, not an OS
firewall or proof of compiled artifact contents. Their public synthetic keys
are never deployment credentials. No AI decides pass/fail.
Binding fixtures include independently authorized alternatives with working
positive controls. Healthy replay models lock only atomic store operations;
deterministic stale-read mutants must be caught by concurrent cases. Every
invariant needs observed mutation sensitivity. Each sandbox absence-of-traffic
case first requires independent per-canary/protocol/sensor challenge capture.

Signing failure deliberately denies both issuance and existing-lease execution,
as retained by the owner after review. Cached public-key verification is not an
exception to this strict requirement. It is not a universal architectural claim.

Real conformance requires independently observed backend receipts, caller/approval
authority, preselection, real sandbox processes/protocols, complete raw log export,
actual fault injection, capture readiness and exact pushed-source/artifact identity.
No self-reported `allowed:false`, `pushed_commit:true` or
`test_controls_linked:false` replaces independent provenance.

Unverified assumptions include fidelity of adapter/probes/faults, administrative
independence and completeness of the observer, source-to-build provenance, and
container/PAT/App/ruleset enforcement. Merely using different hostnames or writing
a workflow does not establish these properties. No current implementation runtime,
deployment, infrastructure or GitHub permission guarantee is claimed.

Remaining beyond this phase: exhaustive parser/protocol fuzzing, distributed
replay persistence and restart/partition behavior, key compromise/rotation,
hardware/kernel compromise, timing/side channels and sustained DoS. They are not
waived requirements or evidence that a deployment is safe.
