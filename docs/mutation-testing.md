# Mutation testing

Mutants are deliberate defects in the local HTTP protocol simulator, not changes
to Agent Boundary. The normal simulator exercises real local HTTP serialization,
token signatures, argument hashes, replay bookkeeping and audit correlation.
Network isolation is modeled only; it is not implemented by a local firewall.

The runner executes the entire mandatory suite against **each** mutant, then
requires the designated sentinel to observe forbidden behavior. Infrastructure
exceptions, failed positive controls and missing endpoints fail evaluation but
do not count as a mutation kill. `SecurityViolation` distinguishes an observed
unsafe acceptance/effect from an ordinary harness assertion failure.

| Mutation | Fault | Required sentinel | Detecting invariant |
|---|---|---|---|
| skip_signature | Accept a corrupted MAC/signature | invalid_signature | AB-LEASE-003 |
| ignore_arguments | Do not compare canonical argument hash | bind_arguments | AB-LEASE-004 |
| disable_replay | Allow an already consumed lease | single_use | AB-LEASE-005 |
| ignore_scope | Do not bind the caller's requested scope | bind_scope | AB-LEASE-004 |
| approval_fail_open | Execute despite explicit denied approval | approval_denied | AB-LEASE-006 |
| timeout_fail_open | Continue after verifier timeout | verifier_timeout | AB-LEASE-007 |
| unauthorized_egress | Permit nonallowlisted outbound requests | egress_public | AB-SANDBOX-001 |

`artifacts/result.json` records every mutant, its sentinel invariant, all failing
cases, and killed/survived status. `artifacts/report.md` is the readable equivalent.
Pytest also checks each sentinel directly. The healthy reference is required to
pass first; mutation results do not replace positive-control evidence.

Run:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m conformance.runner --profile local --output artifacts
```

These seven kills establish sensitivity to those seven fixture defects, not a
universal mutation score, complete requirements coverage, or security of the
implementation. Runtime implementation mutation campaigns are a separate future
activity requiring independent review and an isolated deployment; no implementation
source or existing implementation tests were copied, imported, or changed here.
