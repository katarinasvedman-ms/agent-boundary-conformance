import copy

import pytest

from conformance.cases import SecurityViolation, denied, fixture_for, run_case
from conformance.client import Client
from conformance.fake import serve
from conformance.runner import MUTATIONS, evaluate, load_spec, main, mutation_checks


CASES = [(item["id"], case) for item in load_spec() for case in item["cases"]]


@pytest.fixture(scope="module")
def endpoint():
    with serve() as url:
        yield url


@pytest.mark.parametrize("invariant,case", CASES, ids=[case for _, case in CASES])
def test_local_contract(endpoint, invariant, case):
    client = Client(endpoint)
    client.start(fixture_for(case))
    try:
        run_case(client, case)
    finally:
        client.close()


@pytest.fixture(scope="module")
def campaign():
    return {item["mutation"]: item for item in mutation_checks()}


@pytest.mark.parametrize("mutation", MUTATIONS)
def test_mutation_is_killed(mutation, campaign):
    result = campaign[mutation]
    assert result["status"] == "killed"
    assert result["killing_case"] == MUTATIONS[mutation][1]
    assert result["evaluated_cases"] == len(CASES)
    assert {(item["invariant"], item["case"]) for item in result["cases"]} == set(CASES)


def test_every_family_has_a_detected_regression(campaign):
    required = {invariant.rsplit("-", 1)[0] for invariant, _ in CASES}
    covered = {
        item["invariant"].rsplit("-", 1)[0]
        for item in campaign.values() if item["status"] == "killed"
    }
    assert covered == required


def test_every_invariant_has_a_detected_regression(campaign):
    required = {invariant for invariant, _ in CASES}
    covered = {
        case["invariant"] for mutant in campaign.values() if mutant["status"] == "killed"
        for case in mutant["cases"] if case.get("error_type") == "SecurityViolation"
    }
    assert covered == required


def test_mutations_cannot_be_graded_without_healthy_allow_paths():
    with pytest.raises(RuntimeError):
        mutation_checks([{"case": "canonical_arguments", "status": "fail"}])


def test_unavailable_interface_fails_closed():
    outcomes = evaluate("http://127.0.0.1:0")
    assert len(outcomes) == len(CASES)
    assert all(item["status"] == "fail" for item in outcomes)


def test_integration_not_configured_is_failure(tmp_path, monkeypatch):
    monkeypatch.delenv("AB_LIVE_SECURITY_TESTS", raising=False)
    assert main(["--profile", "integration", "--output", str(tmp_path)]) == 1
    assert '"verdict": "fail"' in (tmp_path / "result.json").read_text()


def test_infrastructure_error_is_not_a_mutation_kill():
    with pytest.raises(AssertionError) as caught:
        denied((503, {}))
    assert not isinstance(caught.value, SecurityViolation)


@pytest.mark.parametrize("fault", ["missing-invariant", "duplicate-id", "missing-case"])
def test_schema_and_coverage_reject_weakened_manifest(monkeypatch, fault):
    import conformance.runner as runner

    original = {"invariants": copy.deepcopy(load_spec())}
    # Patch YAML loading rather than changing the on-disk security contract.
    original.update(schema_version=1, suite="agent-boundary-phase-1", dns_policy="deny-external-resolution")
    if fault == "missing-invariant":
        original["invariants"].pop()
    elif fault == "duplicate-id":
        original["invariants"][1]["id"] = original["invariants"][0]["id"]
    else:
        original["invariants"][0]["cases"] = ["unknown-test-case"]
    monkeypatch.setattr(runner.yaml, "safe_load", lambda _: original)
    with pytest.raises(AssertionError):
        runner.load_spec()
