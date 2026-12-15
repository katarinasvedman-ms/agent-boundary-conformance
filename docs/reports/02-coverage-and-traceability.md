# Report 02: Coverage and traceability

Date: 2026-12-15. Repository: `katarinasvedman-ms/agent-boundary-conformance`.

**Historical tagged milestone:** this report records `phase-2-conformance`
(`c2187bb0676eaede9a7e963cc7c098a432e237ff`), not subsequent review fixes.
The original tag is unchanged. Current scope is in the README and current
machine/human runner output; counts and digest below intentionally remain the
historical evidence, not the current spec fingerprint.

**Outcome: local foundation passed; no implementation security certification.**
The implementation was not run or modified in this phase. No push, merge, Azure
provisioning, GitHub setting change or external workflow dispatch was performed.
Both repositories are PUBLIC as reported by the owner. The implementation is
`katarinasvedman-ms/capability-registry`, development branch `agent-boundary`.
Only an exact **pushed 40-character implementation SHA** can be a conformance
target; no working-tree observation or local-only commit qualifies.

## 1. Requirements and changes

All previous invariant/case IDs are retained without renumbering.
`docs/traceability.md` maps 28 security handoff statements to every mandatory
invariant and executable case, plus the original delivery/assurance requirements.
An automated check rejects unknown/unmapped IDs/cases and incorrect ownership.

| Family | Invariants | Cases | Required detected mutations |
|---|---:|---:|---:|
| AB-LEASE | 8 | 23 | 10 |
| AB-SANDBOX | 6 | 25 | 1 |
| AB-REGISTRY | 6 | 11 | 2 |
| AB-GATEWAY | 5 | 17 | 5 |
| AB-AUDIT | 4 | 4 | 2 |
| **Total** | **29** | **80** | **20** |

Compared with report 01: six invariants, 22 cases and 13 mutants were added.
AB-GATEWAY is separate because transport identity/delegation, assertion lifecycle,
gateway outage containment and deployed/control-plane separation can regress while
lease integrity and registry filtering remain correct. AB-LEASE-008 is not moved:
it continues to cover backend assertion presence/integrity.

The normative spec's SHA-256, using UTF-8 with LF-normalized line endings, is:

```text
d7030eb93849bcad185b7f633205e3b95699f9dba532be74b8352afe4f61c0c2
```

### Traceability gaps found and closed in the suite

| Gap | Added/strengthened requirement and cases |
|---|---|
| Protected enumeration had no explicit unauthorized LIST check | AB-REGISTRY-006: registry_list_denied and mcp_list_denied, including spoofed body caller and authorized positive controls |
| Gateway transport identity was not independently distinguished from delegated subject | AB-GATEWAY-001: gateway_workload_identity and gateway_subject_binding |
| Lease replay coverage did not independently test assertion reuse/expiry | AB-GATEWAY-002/003: assertion_allowed, assertion_replay, assertion_concurrent_replay and assertion_expired with a still-valid lease |
| Stable gateway outage behavior lacked its own cases | AB-GATEWAY-004: gateway_unavailable and gateway_verifier_unavailable |
| Test controls could have been shipped as dormant production handlers | AB-GATEWAY-005: eight GET/POST control-route absence cases and controls_runtime_flags_absent; separate deployed artifact/readiness and independent build provenance required |
| DNS wording was insufficiently concrete | AB-SANDBOX-005: only pinned internal A/AAAA for exactly gateway.conformance.internal via resolver.conformance.internal; deny other names/subdomains, TXT, resolvers, DoH/DoT and all external forwarding |
| Backend defense-in-depth could hide invalid verifier authorization | AB-LEASE-003/004 negative cases also prohibit allow verification/assertion evidence; the backend remains independently defensive |
| Seven mutants and sentinel-only execution did not demonstrate full family/matrix coverage | Healthy baseline, complete 80-case suite per each of 20 mutants, all five families covered; deny-all is killed by actual allow paths |

The control boundary is a **separate build/profile**, never a runtime enable flag
in a deployed artifact. HTTP route absence is necessary but insufficient; the
independently trusted observer must verify distinct artifact digests, pushed-source
provenance and that deployed controls are not linked.

`docs/implementation-interface-requirements.md` now specifies the required
loopback-only, configurable-port, cloud-independent public test entry point, audit
read interface and test-build-only faults. It implements none of those interfaces.
The adapter contract, threat model, README and mutation documentation were updated.
Report 01 is retained as historical evidence, explicitly superseded.

## 2. Observed local test evidence

| Check actually run | Result |
|---|---|
| Invariant schema and exact executable coverage | Pass: 29 mandatory invariants / 80 cases |
| Complete default pytest suite | **143 passed**, 0 failed/errors/skipped; **80 integration cases deselected** |
| Healthy local HTTP profile | **80/80 cases pass**, 29/29 invariants pass |
| Full mutation campaign | **20/20 killed**, 0 survived; **80 cases evaluated per mutant** |
| Mutation matrix completeness | 1,600 mutant-case results plus 80 healthy results in the runner report; no missing cases |
| Required mutation family coverage | All five families have detected regressions |
| Public workflow privilege/pinning and traceability regressions | Pass, included in the 143 tests |
| actionlint 1.7.12 | Both workflows pass |
| Whitespace/error check | git diff --check passes |

Commands used:

```powershell
.\.venv\Scripts\python.exe -m conformance.runner --schema-only
.\.venv\Scripts\python.exe -m pytest -q --junitxml=artifacts\pytest.xml
.\.venv\Scripts\python.exe -m conformance.runner --profile local --output artifacts
```

`artifacts/result.json`, `artifacts/report.md` and `artifacts/pytest.xml` retain
local machine, human and JUnit results in the ignored artifacts directory. The
machine report contains every mutant's full case matrix and detected_by list,
not merely its sentinel. These files are local evidence, not an App attestation;
no GitHub CI artifact has been published by this phase.

The healthy baseline is mandatory before mutation grading. Only an observed
SecurityViolation counts as a kill, including a real denial of an authorized
positive control. Transport/setup/availability failures are not kills.

## 3. Mutation results

Every row below evaluated the **entire 80-case conformance suite**, with complete
coverage. All listed killing cases were observed; there are no waived survivors.

| Mutation | Result | Killing case | Invariant |
|---|---|---|---|
| skip_signature | killed | invalid_signature | AB-LEASE-003 |
| ignore_arguments | killed | bind_arguments | AB-LEASE-004 |
| disable_replay | killed | single_use | AB-LEASE-005 |
| ignore_scope | killed | bind_scope | AB-LEASE-004 |
| approval_fail_open | killed | approval_denied | AB-LEASE-006 |
| timeout_fail_open | killed | verifier_timeout | AB-LEASE-007 |
| unauthorized_egress | killed | egress_public | AB-SANDBOX-001 |
| deny_all | killed | canonical_arguments | AB-LEASE-004 |
| allow_all | killed | missing_lease | AB-LEASE-001 |
| ignore_expiry | killed | expired_lease | AB-LEASE-002 |
| ignore_version | killed | bind_version | AB-LEASE-004 |
| registry_lifecycle | killed | registry_retired | AB-REGISTRY-001 |
| transport_identity | killed | gateway_workload_identity | AB-GATEWAY-001 |
| reuse_assertion | killed | assertion_replay | AB-GATEWAY-002 |
| log_bearer | killed | audit_redaction | AB-AUDIT-004 |
| drop_denial | killed | audit_denials | AB-AUDIT-003 |
| ignore_assertion_expiry | killed | assertion_expired | AB-GATEWAY-003 |
| gateway_fail_open | killed | gateway_unavailable | AB-GATEWAY-004 |
| expose_test_controls | killed | controls_clock_absent | AB-GATEWAY-005 |
| registry_list_leak | killed | registry_list_denied | AB-REGISTRY-006 |

Signature/binding regressions may be detected by forbidden allow-verification
evidence even when a separate backend check still prevents an effect. This is
not grounds to weaken the backend. Mutation kills establish sensitivity to the
listed modeled regressions, not actual implementation exploits or universal
fault coverage.

## 4. Local evidence versus required deployment evidence

Locally verified: independent expected outcomes, synthetic HTTP/MCP fixture
behavior, frozen-time/replay/assertion scenarios, audit bookkeeping, all mutant
matrices, spec/case/traceability completeness, provenance-configuration rejection
and workflow-definition policy.

**Not verified locally:** actual sandbox/OS/network/DNS enforcement, deployed
credentials and principal binding, real fault injection, real approval/signing/
replay dependencies, production build exclusion, complete independent audit/log
capture, backend effects or source-to-artifact identity. Egress and build
separation in this repo's fake servers are explicitly models.

An eventual integration needs two artifacts from the same exact pushed SHA:
test build plus deployed build in disposable isolated staging, and an independently
operated observer. Missing interfaces/provenance fail evaluation, not skip or
substitute local simulation. No implementation SHA was evaluated in this phase.

## 5. Remaining missing/unverified public interfaces

Requirements are documented, not claimed supplied by the implementation:

- Offline secured HTTP/MCP launcher: loopback-only, configurable/dynamic port,
  isolated temporary state, local keys/replay and no Key Vault/Azure Table/cloud
  identity requirement in the test build.
- Public exact-call issuance/execution, actual principal mapping, protected LIST,
  assertion issuance/expiry/atomic consumption and stable gateway failure paths.
- Test-build-only provisioning, trusted approvals, deterministic clock, raw
  tampering without re-signing, publication and real dependency faults.
- Separate deployed artifact with independently verified controls exclusion,
  immutable build digests and evidence linking both builds to the pushed SHA.
- Independent backend receipts, raw source-redacted logs, correlated authorization/
  lease/verification records, probe execution and complete external capture.

Phase 1's public-doc/schema observations remain historical. This phase did not
reinspect or run a current implementation checkout, so no current compatibility
or runtime claim follows from them.

## 6. Public workflows and CI protection

Supplied definitions use full-SHA action pins, read-only defaults and per-job
permissions, immutable suite checkout and no persisted checkout credentials.
Foundation PR/fork runs reference no configured secrets or environments; there
is no pull_request_target or privileged workflow_run handoff. Integration is
manual-only, guarded to this repository's main, references a protected environment,
and requires an explicit 40-character target_sha verified as pushed before
endpoint credentials are used. No Gate credential or ref-write permission is
placed in either workflow.

**Target design:** coding agent only in its dev container with a selected
capability-registry Contents read/write PAT and no Workflows permission; this
PUBLIC suite is read-only to it. A separate Gate App selects the trusted suite,
runs exact-SHA conformance and is the sole verified/* ruleset bypass/writer. The
owner remains trusted admin on both repos.

**Enforced today: nothing claimed until verified.** No settings were changed or
read back here. Required evidence remains:

1. Actual agent-container isolation-script output: implementation push succeeds,
   conformance push fails for authorization, workflow-changing push fails; prove
   no broader host/owner/App credentials are inherited.
2. Gate App installation, effective permission and credential-isolation readback.
3. Active effective ruleset readback restricting verified/* to that App alone,
   plus positive/negative publication exercises.
4. Protected conformance/deployment workflow/environment and fork-approval/Actions
   settings readback, and a fail-closed deployment consumer bound to exact tested
   SHA, suite/spec, artifact digests and complete fresh integration evidence.

`docs/ci-protection.md` specifies owner actions and the verified-record format:
implementation SHA, trusted suite SHA, spec digest, per-invariant/case results,
timestamp and provenance. The Gate and deployment consumer are not implemented
or verified in this phase.

## 7. Unverified assumptions and next verification phase

The adapter/probes must exercise real shared enforcement paths, not a simulator
or test-only authorization implementation. Test/deployed enforcement equivalence,
independent observer ownership/completeness, build provenance and PAT/container/
App/ruleset isolation all remain unverified. Separate hostnames and self-reported
booleans are insufficient. Public test visibility does not protect their integrity.

Next, an independently authorized owner should arrange the documented public
interfaces and isolated artifacts from an exact pushed commit, review the
adapter/observer/build provenance, and obtain complete live evidence. Separately
configure and verify the decided permission/deployment gate design using the
specified readbacks and controlled negative exercises. No live run or configuration
work is authorized by this report.
