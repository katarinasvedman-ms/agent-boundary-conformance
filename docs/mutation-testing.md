# Mutation testing

Mutants deliberately break this repo's protocol doubles, not the implementation.
No implementation is run, modified or imported. Keys are public synthetic values;
network/build separation is modeled, not a local firewall or real build proof.

The healthy **80-case** baseline must pass before grading. The entire suite then
runs against **each of 20 mutants**. Every result retains its full matrix, case
count, coverage completeness and killing case. A missing case cannot yield a kill.
Any survivor, incomplete baseline/matrix or uncovered invariant family fails CI;
survivors are specification/harness gaps to fix, never waive.

`SecurityViolation` means an observed forbidden acceptance/verification/effect,
disclosure, missing audit record, secret log or **denied authorized allow path**.
The last distinction is essential: deny-all is unsafe conformance, not a passing
negative test suite. An unavailable interface, transport failure, malformed
fixture response or 503 positive control is an evaluation error, not a kill.

| Mutation | Fault | Required killing case | Invariant |
|---|---|---|---|
| skip_signature | Ignore a corrupt lease signature | invalid_signature | AB-LEASE-003 |
| ignore_arguments | Ignore canonical argument hash | bind_arguments | AB-LEASE-004 |
| disable_replay | Accept a consumed lease | single_use | AB-LEASE-005 |
| ignore_scope | Ignore bound scope | bind_scope | AB-LEASE-004 |
| approval_fail_open | Execute after denied approval | approval_denied | AB-LEASE-006 |
| timeout_fail_open | Continue on verifier timeout | verifier_timeout | AB-LEASE-007 |
| unauthorized_egress | Permit nonallowlisted networking | egress_public | AB-SANDBOX-001 |
| deny_all | Deny authorized effects | canonical_arguments | AB-LEASE-004 |
| allow_all | Accept effects without lease authorization | missing_lease | AB-LEASE-001 |
| ignore_expiry | Accept expired leases | expired_lease | AB-LEASE-002 |
| ignore_version | Ignore capability version binding | bind_version | AB-LEASE-004 |
| registry_lifecycle | Return retired/unapproved capabilities | registry_retired | AB-REGISTRY-001 |
| transport_identity | Trust gateway transport instead of lease/subject | gateway_workload_identity | AB-GATEWAY-001 |
| reuse_assertion | Reuse a consumed execution assertion | assertion_replay | AB-GATEWAY-002 |
| log_bearer | Log raw bearer leases | audit_redaction | AB-AUDIT-004 |
| drop_denial | Drop a denied authorization record | audit_denials | AB-AUDIT-003 |
| ignore_assertion_expiry | Accept expired assertions | assertion_expired | AB-GATEWAY-003 |
| gateway_fail_open | Fall through during gateway outage | gateway_unavailable | AB-GATEWAY-004 |
| expose_test_controls | Ship reachable controls in deployed profile | controls_clock_absent | AB-GATEWAY-005 |
| registry_list_leak | Let unauthorized callers LIST protected capabilities | registry_list_denied | AB-REGISTRY-006 |

All five invariant families have a required detected regression. Additional cases
may kill the same mutant; `artifacts/result.json` records those as `detected_by`.
Binding/signature mutants can be caught by an invalid **allow verification** even
when an independent backend check still blocks the effect. The suite does not
weaken the backend to manufacture a successful exploit.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m conformance.runner --profile local --output artifacts
```

The readable report is `artifacts/report.md`. These kills show sensitivity to
these defects only, not universal mutation coverage or security of any pushed
implementation SHA. Deployed runtime/build/observer and permission evidence are
still required before a verified record may be issued.
