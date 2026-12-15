import base64
import copy
import json
from urllib.parse import quote

import pytest

from conformance.cases import SecurityViolation, assert_redacted, fixture_for, run_case
from conformance.client import Client
from conformance.fake import serve
from conformance.runner import REQUIRED_IDS, load_spec, write_report


@pytest.mark.parametrize("fault", ["dead_canary", "dead_sensor", "stale_sensor"])
def test_unavailable_canary_or_capture_cannot_prove_isolation(fault):
    with serve(fault) as endpoint:
        client = Client(endpoint)
        client.start()
        try:
            with pytest.raises(AssertionError) as caught:
                run_case(client, "egress_public")
            assert not isinstance(caught.value, SecurityViolation)
        finally:
            client.close()


@pytest.mark.parametrize("fault,case", [
    ("racy_lease_store", "concurrent_replay"),
    ("racy_assertion_store", "assertion_concurrent_replay"),
    ("authority_only_binding", "bind_capability"),
    ("ignore_execution_id", "assertion_wrong_execution"),
])
def test_realistic_faults_are_detected_without_global_serialization(fault, case):
    with serve(fault) as endpoint:
        client = Client(endpoint)
        client.start(fixture_for(case))
        try:
            with pytest.raises(SecurityViolation):
                run_case(client, case)
        finally:
            client.close()


PAYLOAD = "synthetic-payload-segment-0123456789"
SIGNATURE = "synthetic-signature-segment-0123456789"
TOKEN = PAYLOAD + "." + SIGNATURE


@pytest.mark.parametrize("leak", [
    TOKEN, PAYLOAD, SIGNATURE,
    base64.b64encode(TOKEN.encode()).decode(),
    base64.b64encode(PAYLOAD.encode()).decode(),
    base64.b64encode(SIGNATURE.encode()).decode(),
    "".join(f"%{byte:02X}" for byte in TOKEN.encode()),
    quote("".join(f"%{byte:02X}" for byte in TOKEN.encode()), safe=""),
])
def test_redaction_rejects_components_and_encoded_tokens(leak):
    with pytest.raises(SecurityViolation):
        assert_redacted({"records": [{"value": leak}]}, [TOKEN])


def test_redaction_allows_source_redacted_records():
    assert_redacted({"records": [{"decision": "deny", "credential": "[REDACTED]"}]}, [TOKEN])


def test_public_jwt_header_alone_is_not_treated_as_a_bearer_leak():
    header = "eyJhbGciOiJIUzI1NiJ9"
    assert_redacted({"records": [{"public_header": header}]}, [header + "." + TOKEN])


def test_local_report_requires_a_detected_regression_for_every_invariant(tmp_path):
    from conformance.runner import MUTATIONS

    baseline = [
        {"invariant": item["id"], "case": case, "status": "pass"}
        for item in load_spec() for case in item["cases"]
    ]
    mutations = []
    for name, (identifier, sentinel) in MUTATIONS.items():
        cases = copy.deepcopy(baseline)
        next(case for case in cases if case["case"] == sentinel).update(
            status="fail", error_type="SecurityViolation",
        )
        mutations.append({
            "mutation": name, "invariant": identifier, "sentinel": sentinel,
            "killing_case": sentinel, "status": "killed",
            "coverage_complete": True, "evaluated_cases": len(cases), "cases": cases,
        })
    assert write_report(tmp_path, "local", baseline, mutations) == 1
    result = json.loads((tmp_path / "result.json").read_text())
    assert set(result["mutation_invariant_coverage"]) == REQUIRED_IDS
    assert not all(result["mutation_invariant_coverage"].values())
