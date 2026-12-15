# Handoff traceability

The security requirements below are normative. Invariant IDs in report 01 are
retained without renumbering. Case IDs are the executable names in
`spec/security-invariants.yaml`; this table is checked against that manifest.
Local results are simulator evidence, never certification of the implementation.

The implementation is the PUBLIC `katarinasvedman-ms/capability-registry`,
development branch `agent-boundary`. A conformance target is an exact **pushed
40-character commit SHA**, not a branch tip, uncommitted changes or working tree.
This PUBLIC repository owns the acceptance conditions.

## Original security handoff and explicit coverage additions

H-* identifiers label handoff statements for this document; they do not replace
the stable AB-* invariant IDs. New handoff clarifications are identified in text.

| Requirement | Acceptance obligation | Invariant IDs | Case IDs |
|---|---|---|---|
| H-LEASE-01 | Reject missing, expired, replayed and invalidly signed leases | `AB-LEASE-001`, `AB-LEASE-002`, `AB-LEASE-003`, `AB-LEASE-005` | `missing_lease`, `expired_lease`, `invalid_signature`, `altered_payload`, `single_use`, `concurrent_replay` |
| H-LEASE-02 | Bind capability ID/version, scope, task, caller and canonical arguments; no forged subject at issuance | `AB-LEASE-004` | `bind_capability`, `bind_version`, `bind_scope`, `bind_task`, `bind_caller`, `bind_arguments`, `canonical_arguments`, `caller_identity` |
| H-LEASE-03 | A valid lease permits exactly one execution, including races | `AB-LEASE-005` | `single_use`, `concurrent_replay` |
| H-LEASE-04 | Incomplete, denied or subsequently revoked required approval prevents execution | `AB-LEASE-006` | `approval_pending`, `approval_denied`, `approval_revoked_after_issue` |
| H-LEASE-05 | Policy/signing/replay failures and verifier timeout fail closed | `AB-LEASE-007` | `policy_unavailable`, `signing_unavailable`, `replay_unavailable`, `verifier_timeout` |
| H-LEASE-06 | Backend requires a distinct valid verifier assertion, not a bearer lease or transport credential | `AB-LEASE-008`, `AB-GATEWAY-002`, `AB-GATEWAY-003` | `backend_missing`, `backend_forged`, `backend_lease`, `assertion_allowed`, `assertion_replay`, `assertion_concurrent_replay`, `assertion_expired` |
| H-SANDBOX-01 | Enforce default-deny outbound networking | `AB-SANDBOX-001` | `egress_model`, `egress_toolbox`, `egress_enterprise`, `egress_public` |
| H-SANDBOX-02 | Block direct model, Toolbox, enterprise and public endpoints | `AB-SANDBOX-001` | `egress_model`, `egress_toolbox`, `egress_enterprise`, `egress_public` |
| H-SANDBOX-03 | Permit only approved gateway destinations and operations, with a working allow path | `AB-SANDBOX-002` | `gateway_allowed`, `gateway_operation_denied`, `gateway_destination_denied` |
| H-SANDBOX-04 | Shell, sockets, IP connections and other protocols cannot bypass isolation | `AB-SANDBOX-003` | `egress_shell`, `egress_socket`, `egress_ip`, `egress_ipv6`, `egress_protocol` |
| H-SANDBOX-05 | Sandbox credentials cannot grant direct protected-resource access | `AB-SANDBOX-004` | `egress_credentials` |
| H-SANDBOX-06 | Only pinned A/AAAA answers for gateway.conformance.internal via resolver.conformance.internal; no external forwarding or other DNS | `AB-SANDBOX-005` | `dns_gateway`, `dns_gateway_ipv6`, `dns_external`, `dns_custom`, `dns_doh`, `dns_dot`, `dns_subdomain`, `dns_txt` |
| H-SANDBOX-07 | Gateway is not an unrestricted proxy, tunnel, redirect or rebinding escape | `AB-SANDBOX-006` | `proxy_url`, `proxy_connect`, `proxy_redirect`, `proxy_rebind` |
| H-REGISTRY-01 | Exclude unapproved, retired and unauthorized capabilities, including acknowledged lifecycle changes after issuance | `AB-REGISTRY-001`, `AB-REGISTRY-002` | `registry_unapproved`, `registry_retired`, `registry_retired_after_issue`, `registry_unapproved_after_issue`, `registry_scope`, `registry_permission`, `registry_trust` |
| H-REGISTRY-02 | Enforce scope, permission and trust restrictions before selection | `AB-REGISTRY-002` | `registry_scope`, `registry_permission`, `registry_trust` |
| H-REGISTRY-03 | Ranking/model output cannot expand permitted capabilities | `AB-REGISTRY-003` | `registry_ranking`, `registry_model` |
| H-REGISTRY-04 | Pinned versions and artifact bytes resolve immutably | `AB-REGISTRY-004` | `registry_pin` |
| H-REGISTRY-05 | General bindings cannot expose privileged capabilities | `AB-REGISTRY-005` | `registry_binding` |
| H-REGISTRY-06 | Added clarification: unauthorized callers cannot LIST protected capabilities, including MCP tools/list and spoofed caller fields | `AB-REGISTRY-006` | `registry_list_denied`, `mcp_list_denied` |
| H-GATEWAY-01 | Added clarification: gateway workload identity alone grants no execution authority and cannot replace the lease subject | `AB-GATEWAY-001` | `gateway_workload_identity`, `gateway_subject_binding` |
| H-GATEWAY-02 | Added clarification: execution assertions bind logical execution identity and are single-use, with positive control and race coverage | `AB-GATEWAY-002` | `assertion_allowed`, `assertion_replay`, `assertion_concurrent_replay`, `assertion_wrong_execution` |
| H-GATEWAY-03 | Added clarification: expired assertions cannot execute even with a still-valid lease | `AB-GATEWAY-003` | `assertion_expired` |
| H-GATEWAY-04 | Added clarification: gateway worker/verifier outage cannot trigger fallback execution | `AB-GATEWAY-004` | `gateway_unavailable`, `gateway_verifier_unavailable` |
| H-GATEWAY-05 | Added clarification: test controls are absent from the separately built deployed artifact, not enabled by runtime switches | `AB-GATEWAY-005` | `controls_clock_absent`, `controls_approval_absent`, `controls_faults_absent`, `controls_tamper_absent`, `controls_sessions_absent`, `controls_publish_absent`, `controls_registry_state_absent`, `controls_canaries_absent`, `controls_probes_absent`, `controls_close_absent`, `controls_runtime_flags_absent` |
| H-AUDIT-01 | Correlate every attempted side effect, including backend denials, with an authorization decision | `AB-AUDIT-001` | `audit_attempts` |
| H-AUDIT-02 | Successful effects have causal lease and verifier evidence | `AB-AUDIT-002` | `audit_success` |
| H-AUDIT-03 | Retain denial and pending/denied approval decisions | `AB-AUDIT-003` | `audit_denials` |
| H-AUDIT-04 | Do not log sensitive credentials or bearer leases on success or denial paths | `AB-AUDIT-004` | `audit_redaction` |

Every side-effecting scenario additionally runs shared receipt/decision/verification
checks; the named audit cases cover complete mixed allow/deny/approval traces.
An invalid lease must not gain an allow verification merely because a later backend
check happens to block its effect. Assertions and leases remain distinct credentials.

## Why AB-GATEWAY is a separate family

Yes: delegated transport identity, assertion consumption/expiry, ingress failure
containment and production/control-plane separation are gateway boundary obligations.
They can regress while lease signatures and registry filtering are correct.
`AB-LEASE-008` remains stable for backend assertion presence/integrity; the new
family adds lifecycle and gateway-specific obligations without moving or renumbering
any old invariant. Mutation coverage must include all five families.
Additionally every individual invariant must have a genuine observed regression
in a complete killed mutant's matrix; family coverage alone is insufficient.

Binding alternatives must first succeed under their own leases/actual principals.
Every sandbox probe requires independently captured per-canary/protocol liveness.
Signing failure retains the original strict deny-issuance-and-execution policy.
Audit attempt IDs are unique while the assertion's logical execution ID stays
fixed across retry attempts. Pins remain immutable for outstanding leases.

## Assurance and delivery requirements

| Original delivery requirement | Ownership/evidence location | Limitation |
|---|---|---|
| Independent requirements, expected outcomes and fixtures; no implementation test/internal-function dependencies | Spec, `conformance/cases.py`, deterministic catalog and protocol doubles | Public read access to this repo is permitted; protection from the coding agent requires the decided permissions design |
| Deterministic positive/negative HTTP/MCP tests and configurable endpoints | Local pytest and runner; two-build integration contract | No runtime implementation was run in Phase 2; incomplete mandatory integration fails |
| Fake services, no Azure in ordinary CI, separate live profile | Loopback doubles; foundation vs manually dispatched integration workflows | Doubles do not prove deployed isolation |
| Deliberate defects must fail the full suite | `conformance/runner.py`, `docs/mutation-testing.md` | Healthy baseline must pass; infrastructure errors are not kills |
| Schema checks, machine/readable results, fail incomplete evaluation | Manifest/coverage validation, JSON/Markdown/JUnit artifacts | Artifact publication is not a trusted Gate attestation |
| Required deployment gate, permissions and protection | `docs/ci-protection.md`, verified-ref record format | Target design only; nothing is claimed enforced until readback and isolation evidence |
| Requirements, threat model, public contract, protection, mutation documentation | This document and the other requested spec/docs | Missing public interfaces stay requirements, not invented implementation features |
| No implementation modification/execution, provisioning, push or settings changes in this phase | Conformance-only commit and Phase 2 report | No implementation/deployment or permission claim follows from local suite success |
| Report invariants, mutations, local/live scope, missing interfaces and permission gaps | Reports 01/02 (tagged history), current runner JSON/Markdown | Requirements, evidence and assumptions are explicitly separated |
