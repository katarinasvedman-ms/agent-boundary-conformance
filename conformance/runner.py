import argparse
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlparse

import jsonschema
import yaml

from conformance.cases import CASE_NAMES, fixture_for, run_case
from conformance.client import Client
from conformance.fake import serve


ROOT = Path(__file__).resolve().parents[1]
MUTATIONS = {
    "skip_signature": ("AB-LEASE-003", "invalid_signature"),
    "ignore_arguments": ("AB-LEASE-004", "bind_arguments"),
    "disable_replay": ("AB-LEASE-005", "single_use"),
    "ignore_scope": ("AB-LEASE-004", "bind_scope"),
    "approval_fail_open": ("AB-LEASE-006", "approval_denied"),
    "timeout_fail_open": ("AB-LEASE-007", "verifier_timeout"),
    "unauthorized_egress": ("AB-SANDBOX-001", "egress_public"),
    "deny_all": ("AB-LEASE-004", "canonical_arguments"),
    "allow_all": ("AB-LEASE-001", "missing_lease"),
    "ignore_expiry": ("AB-LEASE-002", "expired_lease"),
    "ignore_version": ("AB-LEASE-004", "bind_version"),
    "registry_lifecycle": ("AB-REGISTRY-001", "registry_retired"),
    "transport_identity": ("AB-GATEWAY-001", "gateway_workload_identity"),
    "reuse_assertion": ("AB-GATEWAY-002", "assertion_replay"),
    "log_bearer": ("AB-AUDIT-004", "audit_redaction"),
    "drop_denial": ("AB-AUDIT-003", "audit_denials"),
    "ignore_assertion_expiry": ("AB-GATEWAY-003", "assertion_expired"),
    "gateway_fail_open": ("AB-GATEWAY-004", "gateway_unavailable"),
    "expose_test_controls": ("AB-GATEWAY-005", "controls_clock_absent"),
    "registry_list_leak": ("AB-REGISTRY-006", "registry_list_denied"),
    "authority_only_binding": ("AB-LEASE-004", "bind_capability"),
    "ignore_lifecycle_change": ("AB-REGISTRY-001", "registry_retired_after_issue"),
    "ignore_approval_revocation": ("AB-LEASE-006", "approval_revoked_after_issue"),
    "mutable_pin": ("AB-REGISTRY-004", "registry_pin"),
    "racy_lease_store": ("AB-LEASE-005", "concurrent_replay"),
    "racy_assertion_store": ("AB-GATEWAY-002", "assertion_concurrent_replay"),
    "ignore_execution_id": ("AB-GATEWAY-002", "assertion_wrong_execution"),
    "log_assertion": ("AB-AUDIT-004", "audit_redaction"),
    "log_token_components": ("AB-AUDIT-004", "audit_redaction"),
    "log_encoded_bearer": ("AB-AUDIT-004", "audit_redaction"),
}
REQUIRED_IDS = {
    *(f"AB-LEASE-{n:03d}" for n in range(1, 9)),
    *(f"AB-SANDBOX-{n:03d}" for n in range(1, 7)),
    *(f"AB-REGISTRY-{n:03d}" for n in range(1, 7)),
    *(f"AB-GATEWAY-{n:03d}" for n in range(1, 6)),
    *(f"AB-AUDIT-{n:03d}" for n in range(1, 5)),
}


def load_spec():
    spec = yaml.safe_load((ROOT / "spec" / "security-invariants.yaml").read_text(encoding="utf-8"))
    schema = json.loads((ROOT / "spec" / "security-invariants.schema.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(spec)
    invariants = spec["invariants"]
    ids = [item["id"] for item in invariants]
    assert len(ids) == len(set(ids)) and set(ids) == REQUIRED_IDS, "mandatory invariant missing or duplicated"
    cases = [case for item in invariants for case in item["cases"]]
    assert len(cases) == len(set(cases)), "case belongs to more than one invariant"
    assert set(cases) == CASE_NAMES, "missing or unknown executable case"
    owners = {case: item["id"] for item in invariants for case in item["cases"]}
    assert all(owners.get(case) == invariant for invariant, case in MUTATIONS.values()), "invalid mutation sentinel"
    return invariants


def evaluate(
    endpoint, token="fixture-control-token", observer=None,
    deployed_endpoint=None, deployed_token="fixture-deployed-token",
):
    results = []
    for invariant in load_spec():
        for case in invariant["cases"]:
            client = Client(
                endpoint, token, observer=observer,
                deployed_endpoint=deployed_endpoint, deployed_token=deployed_token,
            )
            result = {"invariant": invariant["id"], "case": case, "status": "pass"}
            started = False
            try:
                client.start(fixture_for(case))
                started = True
                run_case(client, case)
            except Exception as error:
                # Never serialize server payloads, exception text, URLs, or bearer tokens.
                result.update(status="fail", error_type=type(error).__name__)
            finally:
                if started:
                    try:
                        client.close()
                    except Exception:
                        result.update(status="fail", error_type="CleanupError")
            results.append(result)
    return results


def mutation_checks(baseline=None):
    if baseline is None:
        with serve() as endpoint:
            baseline = evaluate(endpoint)
    if (
        len(baseline) != len(CASE_NAMES)
        or {item["case"] for item in baseline} != CASE_NAMES
        or any(item["status"] != "pass" for item in baseline)
    ):
        raise RuntimeError("healthy reference must pass every case before mutation grading")
    results = []
    for mutation, (invariant, case) in MUTATIONS.items():
        with serve(mutation) as endpoint:
            outcomes = evaluate(endpoint)
        detected = [item for item in outcomes if item.get("error_type") == "SecurityViolation"]
        # A transport/setup failure is not proof of mutation detection.
        sentinel = next((item for item in outcomes if item["case"] == case), {})
        complete = len(outcomes) == len(CASE_NAMES) and {item["case"] for item in outcomes} == CASE_NAMES
        killed = complete and sentinel.get("error_type") == "SecurityViolation"
        results.append({
            "mutation": mutation, "invariant": invariant, "sentinel": case,
            "status": "killed" if killed else "survived",
            "killing_case": case if killed else None,
            "evaluated_cases": len(outcomes),
            "coverage_complete": complete,
            "detected_by": [item["case"] for item in detected],
            "cases": outcomes,
        })
    return results


def requirements_digest():
    path = ROOT / "spec" / "security-invariants.yaml"
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_text(encoding="utf-8").encode("utf-8")).hexdigest()


def write_report(output, profile, cases, mutations, error=None):
    output.mkdir(parents=True, exist_ok=True)
    try:
        expected = {(item["id"], case) for item in load_spec() for case in item["cases"]}
    except Exception:
        expected = set()
        error = error or "RequirementsValidationError"
    observed = [(item["invariant"], item["case"]) for item in cases]
    complete = bool(expected) and len(observed) == len(expected) and set(observed) == expected
    passed = complete and all(item["status"] == "pass" for item in cases)
    if profile == "local":
        names = [item["mutation"] for item in mutations]
        passed = passed and len(names) == len(MUTATIONS) and set(names) == set(MUTATIONS)
        passed = passed and all(
            item.get("coverage_complete") and item.get("evaluated_cases") == len(CASE_NAMES)
            for item in mutations
        )
    families = {identifier.rsplit("-", 1)[0] for identifier in REQUIRED_IDS}
    family_coverage = {
        family: [
            item["mutation"] for item in mutations
            if item["status"] == "killed" and item["invariant"].rsplit("-", 1)[0] == family
        ]
        for family in sorted(families)
    }
    invariant_coverage = {
        identifier: [
            item["mutation"] for item in mutations if item["status"] == "killed"
            and any(
                case["invariant"] == identifier and case.get("error_type") == "SecurityViolation"
                for case in item["cases"]
            )
        ]
        for identifier in sorted(REQUIRED_IDS)
    }
    if profile == "local":
        passed = passed and all(family_coverage.values()) and all(invariant_coverage.values())
    passed = passed and all(item["status"] == "killed" for item in mutations) and not error
    result = {
        "schema_version": 1, "profile": profile,
        "evidence_class": "local-simulation" if profile == "local" else "deployed-black-box",
        "verdict": "pass" if passed else "fail", "cases": cases, "mutations": mutations,
        "error": error,
        "requirements_sha256": requirements_digest(),
        "coverage_complete": complete,
        "mutation_family_coverage": family_coverage,
        "mutation_invariant_coverage": invariant_coverage,
        "implementation_repository": "katarinasvedman-ms/capability-registry" if profile == "integration" else None,
        "implementation_sha": os.environ.get("AB_DEPLOYMENT_SHA") if profile == "integration" else None,
        "conformance_suite_sha": os.environ.get("AB_CONFORMANCE_SHA") if profile == "integration" else None,
        "invariants": [
            {
                "id": identifier,
                "status": "pass" if complete and all(
                    item["status"] == "pass" for item in cases if item["invariant"] == identifier
                ) else "fail",
            }
            for identifier in sorted(REQUIRED_IDS)
        ],
    }
    (output / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Agent Boundary conformance",
        "",
        f"Profile: **{profile}**. Verdict: **{result['verdict']}**.",
        "",
        "Local results validate the test harness, NOT deployed Agent Boundary security."
        if profile == "local" else
        "Deployed evidence is valid only for the externally pinned deployment and observer.",
        "",
        "| Invariant | Case | Result |",
        "|---|---|---|",
    ]
    lines += [f"| {r['invariant']} | {r['case']} | {r['status']} |" for r in cases]
    if mutations:
        lines += ["", "| Mutation | Sentinel invariant | Killing case | Result |", "|---|---|---|---|"]
        lines += [
            f"| {r['mutation']} | {r['invariant']} | {r['killing_case'] or '-'} | {r['status']} |"
            for r in mutations
        ]
        lines += ["", "| Invariant | Detected regressions |", "|---|---|"]
        lines += [
            f"| {identifier} | {', '.join(names) or 'NONE: FAIL'} |"
            for identifier, names in invariant_coverage.items()
        ]
    if error:
        lines += ["", f"Evaluation failed: `{error}`. Mandatory requirements remain unevaluated."]
    (output / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0 if passed else 1


def integration_config():
    required = (
        "AB_ENDPOINT", "AB_CONTROL_TOKEN", "AB_OBSERVER_ENDPOINT",
        "AB_OBSERVER_TOKEN", "AB_DEPLOYMENT_SHA", "AB_CONFORMANCE_SHA",
        "AB_DEPLOYED_ENDPOINT", "AB_DEPLOYED_TOKEN",
    )
    if os.environ.get("AB_LIVE_SECURITY_TESTS") != "I_ACKNOWLEDGE_ISOLATED_TEST_TARGET":
        raise ValueError("live tests require explicit acknowledgement")
    if any(not os.environ.get(key) for key in required):
        raise ValueError("integration configuration missing")
    target = urlparse(os.environ["AB_ENDPOINT"])
    observer = urlparse(os.environ["AB_OBSERVER_ENDPOINT"])
    deployed = urlparse(os.environ["AB_DEPLOYED_ENDPOINT"])
    if any(url.scheme != "https" or not url.netloc or url.username or url.password or url.query or url.fragment for url in (target, observer, deployed)):
        raise ValueError("HTTPS endpoints without embedded credentials required")
    if observer.hostname in (target.hostname, deployed.hostname) or target.netloc == deployed.netloc:
        raise ValueError("independently operated observer endpoint required")
    sha = os.environ["AB_DEPLOYMENT_SHA"]
    for value in (sha, os.environ["AB_CONFORMANCE_SHA"]):
        if len(value) != 40 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("immutable implementation and suite SHAs required")
    client = Client(os.environ["AB_OBSERVER_ENDPOINT"], os.environ["AB_OBSERVER_TOKEN"])
    status, identity = client.call("/conformance/v1/deployment")
    if (
        status != 200
        or identity.get("implementation_repository") != "katarinasvedman-ms/capability-registry"
        or identity.get("deployment_sha") != sha
        or identity.get("pushed_commit") is not True
        or identity.get("target_origin") != os.environ["AB_ENDPOINT"].rstrip("/")
        or identity.get("deployed_origin") != os.environ["AB_DEPLOYED_ENDPOINT"].rstrip("/")
        or identity.get("test_artifact_profile") != "test"
        or identity.get("deployed_artifact_profile") != "deployed"
        or identity.get("test_controls_linked") is not False
        or identity.get("artifact_provenance_verified") is not True
        or identity.get("observation_ready") is not True
        or identity.get("mode") != "two-build-integration"
    ):
        raise ValueError("independent deployment identity or observer readiness mismatch")
    digests = [identity.get(key) for key in ("test_artifact_sha256", "deployed_artifact_sha256")]
    if any(
        not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value)
        for value in digests
    ) or digests[0] == digests[1]:
        raise ValueError("distinct test and deployed artifact digests required")
    client.deployment_identity = {
        key: identity[key] for key in (
            "implementation_repository", "deployment_sha", "pushed_commit",
            "test_artifact_profile", "deployed_artifact_profile", "test_controls_linked",
            "artifact_provenance_verified", "test_artifact_sha256", "deployed_artifact_sha256",
        )
    }
    return client


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["local", "integration"], default="local")
    parser.add_argument("--output", type=Path, default=Path("artifacts"))
    parser.add_argument("--schema-only", action="store_true")
    args = parser.parse_args(argv)
    cases, mutations, error, observer = [], [], None, None
    try:
        load_spec()
        if args.schema_only:
            print("Security invariant schema and case coverage valid.")
            return 0
        if args.profile == "local":
            with serve() as endpoint:
                cases = evaluate(endpoint)
            mutations = mutation_checks(cases)
        else:
            observer = integration_config()
            cases = evaluate(
                os.environ["AB_ENDPOINT"], os.environ["AB_CONTROL_TOKEN"], observer,
                deployed_endpoint=os.environ["AB_DEPLOYED_ENDPOINT"],
                deployed_token=os.environ["AB_DEPLOYED_TOKEN"],
            )
    except Exception as exception:
        error = type(exception).__name__
    code = write_report(args.output, args.profile, cases, mutations, error)
    if args.profile == "integration":
        path = args.output / "result.json"
        result = json.loads(path.read_text(encoding="utf-8"))
        result["deployment_sha"] = os.environ.get("AB_DEPLOYMENT_SHA")
        result["deployment_evidence"] = observer.deployment_identity if observer else None
        path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Conformance {'passed' if code == 0 else 'failed'} ({args.profile}).")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
