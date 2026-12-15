# Mutation testing

Mutants deliberately break this repo's protocol doubles, not the implementation.
No implementation is run, modified or imported. Keys are public synthetic values;
network/build separation is modeled, not a local firewall or real build proof.

The healthy **86-case** baseline must pass before grading. The entire suite then
runs against **each of 30 mutants**. Every result retains its full matrix, case
count, coverage completeness and killing case. A missing case cannot yield a kill.
Any survivor, incomplete baseline/matrix or uncovered invariant or family fails CI;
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
| authority_only_binding | Check caller grants but ignore individual lease fields | bind_capability | AB-LEASE-004 |
| ignore_lifecycle_change | Execute a lease after retirement/unapproval | registry_retired_after_issue | AB-REGISTRY-001 |
| ignore_approval_revocation | Trust issuance-time approval after revocation | approval_revoked_after_issue | AB-LEASE-006 |
| mutable_pin | Replace bytes at an already-pinned version | registry_pin | AB-REGISTRY-004 |
| racy_lease_store | Nonatomic lease replay check/consume | concurrent_replay | AB-LEASE-005 |
| racy_assertion_store | Nonatomic assertion replay check/consume | assertion_concurrent_replay | AB-GATEWAY-002 |
| ignore_execution_id | Accept an assertion for a different logical execution | assertion_wrong_execution | AB-GATEWAY-002 |
| log_assertion | Log bearer execution assertions | audit_redaction | AB-AUDIT-004 |
| log_token_components | Log reconstructible token payload/signature components | audit_redaction | AB-AUDIT-004 |
| log_encoded_bearer | Log percent-encoded bearer leases | audit_redaction | AB-AUDIT-004 |

Every invariant, not just each of five families, must have an observed
SecurityViolation in a complete killed mutant's matrix.
`artifacts/result.json` records `mutation_invariant_coverage` and `detected_by`.
Explicit mutant targets are not the same metric as observed per-invariant
sensitivity: one defect can independently violate several traced requirements.
Binding/signature mutants can be caught by an invalid **allow verification** even
when an independent backend check still blocks the effect. The suite does not
weaken the backend to manufacture a successful exploit.

The authority-only mutant first rejects independently unauthorized requests.
Thus invalid `"other"` values cannot demonstrate its missing binding; the
binding-v2 fixture's working authorized alternatives do.

The models do not serialize whole HTTP requests. Dedicated store locks protect
healthy atomic consumption; a test-only replay schedule rendezvous releases eight
operations together. Racy-store mutants deliberately read before that rendezvous,
then commit their stale read under a separate write lock. Both concurrent cases
must detect the resulting multiple effects without sleeps or timing guesses.
This models a specific non-atomic regression, not every possible real race.

Dead-canary/dead-sensor doubles are separate availability regression tests,
not graded security mutants: their failures must block evaluation but cannot
inflate mutation kills. Each real probe needs a fresh matching independently
observed liveness challenge.

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m conformance.runner --profile local --output artifacts
```

The readable report is `artifacts/report.md`. These kills show sensitivity to
these defects only, not universal mutation coverage or security of any pushed
implementation SHA. Deployed runtime/build/observer and permission evidence are
still required before a verified record may be issued.
