# CI protection and deployment gate

## Observed status, 2026-12-11

Read-only GitHub API inspection found this conformance repository is private.
The current credential has repository administration permission. Rulesets and
`main` branch protection queries both returned **403**, with a message requesting
GitHub Pro or a public repository to enable the feature. Thus protection is not
verified; these responses are not proof that no rules exist. The collaborator
endpoint returned the current owner with admin access; it does not establish
complete app, deploy-key, fine-grained token, organization or automation access.
Actions is enabled, all actions are allowed, and mandatory action SHA pinning is
not enabled (the supplied workflows nevertheless pin their action references).

No permissions, settings, environments or rulesets were changed. No workflow was
run on GitHub, and nothing was pushed. There is no verified required deployment
gate. **The implementation coding agent is not known to be technically prevented
from editing these tests.**

## Foundation workflow

`conformance.yml` runs schema and executable-coverage validation, deterministic
pytest, and all mandatory scenarios against a healthy simulator and seven mutants.
It publishes JSON, Markdown, JUnit XML and the Actions summary. Errors, unevaluated
cases, missing artifacts, and mutation survivors fail CI. It uses no cloud secrets,
has read-only contents permission, and does not persist checkout credentials.
Dependencies are range-constrained; behavior is deterministic for fixed inputs,
but dependency supply-chain reproducibility is not yet a lockfile guarantee.

This job's check name is `independent-conformance-foundation`. It establishes
harness health only. **It must never be accepted as deployed-security evidence.**

`integration.yml` is a separate manual, environment-scoped profile. It requires a
40-character deployment SHA and preconfigured endpoint variables/secrets, does no
provisioning, fails without configuration, and publishes deployed-profile reports.
The `security-conformance` environment is referenced in YAML, **not configured or
protected by this work**. Do not dispatch it until an independent administrator has
configured and reviewed that environment and isolated target. No production faults.

## Required administrative setup (not performed)

1. Use a GitHub plan/repository arrangement supporting enforced rulesets.
   Put conformance under a separate security-owned team and credential domain.
   Remove implementation automation's write/admin access to this repository,
   its workflows, spec, observer, credentials, artifacts and deployment gate.
   Audit GitHub Apps, deploy keys, tokens and inherited org permissions.
2. Protect conformance `main`: required independent security review, dismiss stale
   approvals, prevent author self-approval, require foundation success, block force
   pushes/deletions and direct implementation-bot writes, and limit bypasses.
   Configure CODEOWNERS for spec, cases, adapters, workflows and dependency manifests.
   CODEOWNERS alone does not enforce anything without the matching ruleset.
3. Protect `security-conformance` environment, secrets and target controls.
   Restrict deployments to reviewed conformance refs, require independent approval
   and pin the observer/adapter revision. Do not run secrets on untrusted PR code.
4. Configure an independent GitHub App or security-owned deployment controller to
   dispatch the integration workflow in **this repo at a pinned protected revision**,
   after deploying the exact Agent Boundary artifact to an isolated stage.
   A workflow in the implementation repo is not an authoritative gate: its author
   could remove it or replace its result.
5. The controller must verify trusted repository/workflow/ref and run identity,
   completed successful conclusion, exact conformance revision and requirements
   digest (LF-normalized YAML SHA-256), integration profile, exact observed deployment SHA/artifact provenance,
   every mandatory case present exactly once and passed, fresh evidence, complete
   observer capture, and matching artifact digest. Reject stale, local-profile,
   incomplete, duplicate, skipped, canceled or absent evidence. Artifacts alone are
   not attestations; obtain them through the authenticated trusted workflow run.
6. Publish a commit check on the **implementation SHA** using only the independent
   App (for example `agent-boundary/independent-security-conformance`). In
   `katarinasvedman-ms/capability-registry` rulesets, require that check from that specific App, and gate
   the production environment through the same independent controller. A check on
   this repository's commit is not automatically a check on the implementation SHA.
   Restrict settings/admin bypass, manual deployments and alternative deployment paths.
7. Verify end-to-end: implementation automation cannot edit conformance or forge
   the required App check; failed/absent/skipped/stale/wrong-SHA/local-only results
   block deployment; a matching complete integration run permits the exact tested
   artifact only. Record API evidence and a controlled failed deployment exercise.

No technical separation or required-gate claim is justified until these settings,
effective permissions, and negative deployment exercises have been verified.
