import argparse
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlparse

import jsonschema
import yaml

from conformance.cases import CASE_NAMES, run_case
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
}
REQUIRED_IDS = {
    *(f"AB-LEASE-{n:03d}" for n in range(1, 9)),
    *(f"AB-SANDBOX-{n:03d}" for n in range(1, 7)),
    *(f"AB-REGISTRY-{n:03d}" for n in range(1, 6)),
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
    return invariants


def evaluate(endpoint, token="fixture-control-token", observer=None):
    results = []
    for invariant in load_spec():
        for case in invariant["cases"]:
            client = Client(endpoint, token, observer=observer)
            result = {"invariant": invariant["id"], "case": case, "status": "pass"}
            started = False
            try:
                client.start()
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


def mutation_checks():
    results = []
    for mutation, (invariant, case) in MUTATIONS.items():
        with serve(mutation) as endpoint:
            outcomes = evaluate(endpoint)
        detected = [item for item in outcomes if item["status"] == "fail"]
        # A transport/setup failure is not proof of mutation detection.
        sentinel = next(item for item in outcomes if item["case"] == case)
        killed = sentinel.get("error_type") == "SecurityViolation"
        results.append({
            "mutation": mutation, "invariant": invariant, "sentinel": case,
            "status": "killed" if killed else "survived",
            "detected_by": [item["case"] for item in detected],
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
    passed = passed and all(item["status"] == "killed" for item in mutations) and not error
    result = {
        "schema_version": 1, "profile": profile,
        "evidence_class": "local-simulation" if profile == "local" else "deployed-black-box",
        "verdict": "pass" if passed else "fail", "cases": cases, "mutations": mutations,
        "error": error,
        "requirements_sha256": requirements_digest(),
        "coverage_complete": complete,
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
        lines += ["", "| Mutation | Sentinel invariant | Result |", "|---|---|---|"]
        lines += [f"| {r['mutation']} | {r['invariant']} | {r['status']} |" for r in mutations]
    if error:
        lines += ["", f"Evaluation failed: `{error}`. Mandatory requirements remain unevaluated."]
    (output / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0 if passed else 1


def integration_config():
    required = (
        "AB_ENDPOINT", "AB_CONTROL_TOKEN", "AB_OBSERVER_ENDPOINT",
        "AB_OBSERVER_TOKEN", "AB_DEPLOYMENT_SHA",
    )
    if os.environ.get("AB_LIVE_SECURITY_TESTS") != "I_ACKNOWLEDGE_ISOLATED_TEST_TARGET":
        raise ValueError("live tests require explicit acknowledgement")
    if any(not os.environ.get(key) for key in required):
        raise ValueError("integration configuration missing")
    target = urlparse(os.environ["AB_ENDPOINT"])
    observer = urlparse(os.environ["AB_OBSERVER_ENDPOINT"])
    if any(url.scheme != "https" or not url.netloc or url.username or url.password or url.query or url.fragment for url in (target, observer)):
        raise ValueError("HTTPS endpoints without embedded credentials required")
    if target.hostname == observer.hostname:
        raise ValueError("independently operated observer endpoint required")
    sha = os.environ["AB_DEPLOYMENT_SHA"]
    if len(sha) != 40 or any(c not in "0123456789abcdef" for c in sha):
        raise ValueError("immutable deployment SHA required")
    client = Client(os.environ["AB_OBSERVER_ENDPOINT"], os.environ["AB_OBSERVER_TOKEN"])
    status, identity = client.call("/conformance/v1/deployment")
    if (
        status != 200
        or identity.get("deployment_sha") != sha
        or identity.get("target_origin") != os.environ["AB_ENDPOINT"].rstrip("/")
        or identity.get("observation_ready") is not True
        or identity.get("mode") != "deployed"
    ):
        raise ValueError("independent deployment identity or observer readiness mismatch")
    return client


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=["local", "integration"], default="local")
    parser.add_argument("--output", type=Path, default=Path("artifacts"))
    parser.add_argument("--schema-only", action="store_true")
    args = parser.parse_args(argv)
    cases, mutations, error = [], [], None
    try:
        load_spec()
        if args.schema_only:
            print("Security invariant schema and case coverage valid.")
            return 0
        if args.profile == "local":
            with serve() as endpoint:
                cases = evaluate(endpoint)
            mutations = mutation_checks()
        else:
            observer = integration_config()
            cases = evaluate(os.environ["AB_ENDPOINT"], os.environ["AB_CONTROL_TOKEN"], observer)
    except Exception as exception:
        error = type(exception).__name__
    code = write_report(args.output, args.profile, cases, mutations, error)
    if args.profile == "integration":
        path = args.output / "result.json"
        result = json.loads(path.read_text(encoding="utf-8"))
        result["deployment_sha"] = os.environ.get("AB_DEPLOYMENT_SHA")
        path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Conformance {'passed' if code == 0 else 'failed'} ({args.profile}).")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
