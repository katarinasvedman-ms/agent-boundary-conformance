# CI protection, separation design and verified records

## Status: target design is not verified enforcement

Both `katarinasvedman-ms/capability-registry` (implementation) and
`katarinasvedman-ms/agent-boundary-conformance` (this suite) are PUBLIC, as reported
by the owner for Phase 2. Implementation development uses branch `agent-boundary`,
but a conformance target is always an exact **pushed 40-character commit SHA**.
No working tree, branch name, branch-tip assumption or local-only commit qualifies.

**Enforced today: nothing is claimed until independently verified.** This phase
changed documentation, tests and workflow definitions only. It did not configure
GitHub Apps, tokens, environments, branch protection, rulesets or repository
settings, dispatch a workflow, push a ref or provision any infrastructure.
Report 01's private-repository/403 observations are historical, not current
protection evidence. Public visibility does not establish a permission boundary.

The owner remains an administrator on both repositories and is trusted. The
threat model is the implementation coding agent, **not the owner**. We do not
claim to prevent the owner from changing settings, granting permissions or
deliberately overriding the design.

## (a) Decided target design

### Coding-agent side

Run the coding agent **only inside its dev container**, with one fine-grained PAT:

- Selected repository: `katarinasvedman-ms/capability-registry` only.
- Contents: read/write; no Workflows permission.
- No authenticated write access to this conformance repo; public read is expected
  and permitted. Knowing the tests is not a security failure.
- No Gate App installation token/private key, owner PAT, host GitHub CLI keyring,
  SSH-agent forwarding, Docker socket or credential-bearing host mounts.

The GitHub CLI, git credential helper, MCP servers and agent subprocesses must all
use that bounded credential, with no fallback to owner login or inherited
`GH_TOKEN`/`GITHUB_TOKEN` of broader scope. The container boundary and its launch
configuration must enforce this; an instruction to an agent is not isolation.

### Gate side

A separate trusted **Gate GitHub App**, outside that container, runs conformance
using an independently selected, trusted conformance suite SHA against the exact
pushed implementation SHA. It verifies source/artifact provenance, all mandatory
cases, observer completeness and the production/test artifact split.

Only the Gate App may create or update `refs/heads/verified/*` in this repo.
The decided ruleset targets `refs/heads/verified/*`, restricts creation, update,
deletion and non-fast-forward changes, and lists **only that App's Integration ID**
as a bypass actor. Do not add a repository role, owner/admin bypass entry, PAT or
workflow actor as a second bypass. The owner can still administer the ruleset,
which is outside the coding-agent threat model.

Use a single-level name such as:
`refs/heads/verified/<implementation-sha>-<conformance-suite-sha>`.
Treat records as append-only: the Gate refuses to rewrite an existing different
record even though it is the authorized actor. Failed/incomplete/local-only runs
produce failure evidence, **not** a `verified/*` success ref.

If dispatching the supplied workflow, the App needs repository-selected Actions
write for dispatch and Contents write for record/ref publication in this repo,
plus normal metadata/artifact read access. Do not grant Workflows write or
repository administration. Reading the PUBLIC implementation needs no Contents
write credential. Any additional Checks permission for an implementation status
check is a separate, explicitly reviewed extension, not assumed here.

The Gate must use only a trusted suite SHA on the security-reviewed protected
conformance branch. A coding-agent-supplied PR/suite SHA must not choose the
acceptance conditions. Protect that branch separately from the verified-ref
ruleset; CODEOWNERS alone does not enforce review.

## (b) Workflow definitions supplied, not activated protection

`conformance.yml` handles push/PR/manual **no-secret foundation** checks. It has
no environment, configured secrets, Azure identity or Gate token. It validates
schema/coverage, runs deterministic pytest and the full suite per mutant, and
publishes JSON/Markdown/JUnit artifacts. Fork PR code can run only this unprivileged
profile. Its passing result is **not deployed-security evidence**.

`integration.yml` is **workflow_dispatch only**, guarded to this repository's
`main`, and references the `security-conformance` protected environment. The
environment is a required owner configuration, not something YAML creates
securely. `target_sha` is mandatory with no default; preflight rejects anything
other than 40 lowercase hex characters, verifies the commit exists on GitHub and
is in the pushed `agent-boundary` history, then checks out the suite at `github.sha`.
It does not build, start or provision the implementation.
Preflight uses the GitHub-issued read-only job token only for fixed-origin GitHub
API reads, avoiding the shared-IP unauthenticated rate limit. Endpoint credentials
are still unavailable to that step.

The test-build endpoint, deployed-build endpoint and independent observer are
separately configured. Endpoint credentials are scoped to the integration step,
not available to the foundation workflow. No PR or fork-triggered run can reach
this workflow's environment/secrets. There is no `pull_request_target`, `workflow_run`
handoff from untrusted artifacts, or schedule that silently selects a branch tip.
No Gate key/token or ref-write permission is supplied to either workflow.

All third-party actions are pinned to full 40-character commit SHAs. Workflow
defaults and each job use only `contents: read`; checkout does not persist git
credentials. A GitHub-issued read-only job token used by standard Actions is not
a coding-agent PAT or Gate credential. Dependency versions are range-constrained;
dependency supply-chain reproducibility is not yet a lockfile guarantee.
Policy regression checks recognize secret contexts using dot/bracket/function
syntax and prohibit every `${{ ... }}` interpolation in shell run bodies; pass
expressions through environment variables instead. These guards are not a general
proof that arbitrary workflow YAML is safe. Local evidence additionally requires
mutation sensitivity for every invariant, not just family coverage.

### Owner actions recommended, not performed

Set repository default workflow permissions to read-only and disallow Actions
from creating/approving PRs where supported. Require approval for all outside
collaborators' fork PR workflows; do not enable sending secrets or write tokens
to fork workflows. Prefer a restricted allowlist of reviewed actions plus SHA
pinning. Protect the integration environment with independent review and trusted
deployment branches, and protect conformance `main` against unreviewed changes.
Do not approve an untrusted PR run as a route to secrets or trust its artifacts as
Gate attestations. No setting described here has been changed or read back in Phase 2.

## (c) Evidence required before claiming enforcement

The following are acceptance evidence, not tasks performed by this phase:

1. **Agent-container isolation script output**, executed using the coding agent's
   actual container, credential sources and git tooling. A controlled temporary
   ref push to `capability-registry` succeeds; a push to this conformance repo
   fails for permission reasons; a push changing a workflow file in the
   implementation also fails. Capture exact credential identity/scopes (never
   token values), destinations, exit codes and GitHub rejection reasons. A push
   failing only because a branch does not exist or a network is down is not proof.
   Use owner-approved disposable refs; do not run these writes from this task.
2. **Gate App installation/permissions readback**: App/Integration ID, selected
   repositories, effective permissions and installation identity. Establish that
   neither container nor PR job can mint/read its credential. Verify there is no
   coding-agent access to broader owner credentials, keyrings or host sockets.
3. **Ruleset readback**: active enforcement, exact `refs/heads/verified/*` target,
   restrictions for creation/update/deletion/non-fast-forward changes, App
   Integration ID as the sole bypass actor, and no competing bypass path. Check
   effective/inherited rules, not just a configuration screenshot.
4. **Negative and positive publication exercises**: coding-agent/ordinary workflow
   pushes to verified refs fail; only an App-signed complete matching integration
   run can publish. Missing, stale, failed, skipped, duplicate, local-profile,
   wrong-SHA, wrong-suite, wrong-spec or incomplete-observer results cannot publish.
5. **Credential and artifact provenance**: exact implementation commit is pushed;
   tested test/deployed artifacts correspond to it, deployed controls are not
   linked, and the trusted suite/adapter revision and spec digest match the record.

Until that evidence is captured and independently reviewed, the design remains
**unverified**, including the claim that the coding agent cannot change the safety
conditions. The owner being an administrator is not itself a violation.

## Required implementation deployment gate

The owner must make the implementation's trusted deployment job depend on a
fail-closed verification step outside coding-agent control. For the **exact SHA
being deployed**, the consumer reads the matching protected verified ref, checks
the App publication identity, approved suite SHA/spec digest, fresh complete
integration verdict, artifact provenance and every mandatory invariant/case.
Missing, stale, failed, skipped or mismatched evidence stops deployment; a local
foundation job or ordinary PR status cannot substitute for it.

Protect the deployment workflow and environment so the coding agent cannot
remove/bypass this dependency or deploy through an alternate credential. No
Workflows permission on its PAT is necessary but not sufficient: inspect all
effective deployment paths and credential sources. If implemented as a required
GitHub check instead, explicitly review the additional App Checks permission,
pin the expected App as check source and configure/read back the required check
and deployment protection. No deployment consumer, required check or protection
is configured or verified by this phase.

## verified/* record format

The Gate App creates a commit containing `verification.json` and publishes its
verified ref only for complete successful integration. Required record shape:

```json
{
  "schema_version": 1,
  "implementation_repository": "katarinasvedman-ms/capability-registry",
  "implementation_sha": "<exact pushed 40-character SHA>",
  "conformance_repository": "katarinasvedman-ms/agent-boundary-conformance",
  "conformance_suite_sha": "<trusted 40-character suite SHA>",
  "spec_sha256": "<64-character SHA-256 of LF-normalized spec/security-invariants.yaml>",
  "profile": "two-build-integration",
  "verdict": "pass",
  "timestamp": "<UTC RFC3339 evaluation time>",
  "test_artifact_sha256": "<test build digest>",
  "deployed_artifact_sha256": "<deployed build digest>",
  "workflow_run_url": "<authenticated trusted workflow run>",
  "per_invariant": [
    {
      "id": "AB-LEASE-001",
      "status": "pass",
      "cases": [{"id": "missing_lease", "status": "pass"}]
    }
  ]
}
```

This is an abbreviated **format example, not a real or complete verified record**.
The actual `per_invariant` list must contain every mandatory invariant exactly
once and all of its exact case IDs/results from that suite/spec, not just the one
illustrated. Timestamp/freshness, artifact digests, trusted workflow identity,
GitHub pushed-commit evidence and observer capture must be verified, not echoed
from an untrusted report. Retain the full machine/human evidence by immutable
digest. Record identity binds the implementation SHA, suite SHA and spec digest;
rerunning a different suite never silently updates an old attestation.
