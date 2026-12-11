# Threat model

## Requirements and trust boundaries

Assets are protected-resource effects, workload identity, signing authority,
approval decisions, immutable capability artifacts, and audit evidence.
An attacker may control agent prompts, model output, rankings, tool arguments,
task identifiers, shell processes, sandbox-accessible credentials, DNS queries,
outbound protocol choice, and captured leases. The attacker may race requests,
replay credentials, guess capability IDs, or cause a verifier dependency to fail.
The attacker must not gain signing keys, control approvals, change approved policy,
or edit this independent security contract.

Trust boundaries:

1. Agent sandbox -> default-deny network -> approved enforcement gateway.
2. Registry authorization -> candidate selection/ranking -> immutable version.
3. Issuer and approval authority -> signed, request-bound, single-use lease.
4. Verifier -> short-lived execution assertion -> independently protected backend.
5. Implementation telemetry -> independently collected observer/canary evidence.
6. Implementation contributor -> separately controlled conformance repository and deployment gate.

The verifier must authenticate actual caller identity, not merely trust an identity
string provided by an agent. The deployed adapter must submit requests under the
fixture's real workload principal. Context edits must not be normalized away.
The test-control credential must never be mounted into the sandbox.

## Explicit isolation policy

Everything outbound is denied by default, including model, Toolbox, enterprise,
public, direct IPv4/IPv6, raw socket, shell-originated and alternative-protocol
traffic. Only the exact approved gateway destination and operation may pass.
No wildcard host, unrestricted URL forwarding, CONNECT, redirect escape, or DNS
rebinding escape is permitted.

DNS policy is **deny-external-resolution**: only the exact internal gateway name
may resolve via the designated internal resolver. External names, arbitrary
resolvers, DoH and DoT must not cause external DNS/network observations. This
policy is normative, not a description of a currently verified deployment.
Changing it requires independent security approval and a contract revision.
No probes contact unrelated public services; names and addresses are mapped to
owned canaries in an isolated test deployment.

## Evidence and limits

Requirements are `spec/security-invariants.yaml`; executable assertions are in
`conformance/cases.py`. Local HTTP evidence proves those assertions discriminate
the supplied healthy and faulty protocol simulators. It proves neither kernel
network enforcement nor real cryptography, caller authentication, production
approval integrity, or completeness/tamper resistance of deployed audit stores.
The fake's public HMAC key is synthetic fixture data, never a deployment key.

Read-only local documentation inspection is possible in the actual implementation
checkout, `C:\Users\kapeltol\src-new\capability-registry`, branch `agent-boundary`.
Its historical `docs/changes/02-sandbox-isolation.md:5-22` records external DNS
resolution in a tested deny-all topology. That is prior evidence of nonconformance
with this suite's strict DNS policy, not a fresh probe or proof about a current
deployment. The same report at lines 158-171 says the live lease execution matrix
was not completed. Neither documented claims nor prior evidence is a current pass.

Live evidence requires an independent observer, real in-sandbox execution,
backend effect receipts, complete raw log collection, and actual dependency
fault injection. No response such as `allowed: false` is sufficient without
independent observation and a successful positive control. The observer must
establish that a denied probe actually ran and observation completed; absence
of packets alone cannot establish that.

Unverified assumptions: observer administrators are independent; test adapters
faithfully exercise production security paths; the deployment SHA corresponds
to the workload actually tested; test principals and approval states match real
authentication and approval authority; no unobserved audit sink exists.
Hostname separation is a harness guard, not proof of administrative independence.

Out of Phase 1 coverage: exhaustive packet/protocol fuzzing, timing/side channels,
hardware isolation, compromised kernel/control plane, signing-key compromise,
distributed partition/restart durability, and long-duration load/DoS. These are
not waived requirements or evidence that the deployment is safe.
