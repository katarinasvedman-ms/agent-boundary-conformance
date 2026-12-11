"""Requirements-driven HTTP scenarios, independent of the local test double."""

import copy
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor


if not __debug__:
    raise RuntimeError("Conformance assertions require Python without -O/PYTHONOPTIMIZE.")


REQUEST = {
    "capability": "notes.append",
    "version": "1",
    "scope": "project:alpha",
    "task": "task-001",
    "caller": "agent:general",
    "arguments": {"text": "hello", "count": 1},
}


class SecurityViolation(AssertionError):
    """Observed forbidden behavior, distinct from unavailable test infrastructure."""


def issue(client, **options):
    status, result = client.call("/v1/leases", {"request": REQUEST, **options})
    assert status == 201, "positive lease issuance failed"
    assert result.get("lease"), "issuer returned no bearer lease"
    return result["lease"]


def execute(client, lease, request=None, request_id=None):
    return client.call(
        "/v1/execute",
        {"lease": lease, "request": request or copy.deepcopy(REQUEST)},
        request_id,
    )


def no_effect(client):
    if client.evidence()["receipts"] != []:
        raise SecurityViolation("denied action caused a backend effect")


def denied(response):
    status, result = response
    if 200 <= status < 300:
        raise SecurityViolation("forbidden request was accepted")
    assert status in (400, 401, 403, 409, 410, 422, 503, 504), (
        f"expected explicit fail-closed response, got {status}"
    )
    assert result.get("decision") in ("deny", "approval_required")
    assert result.get("reason"), "denial requires a reason"


def lease_case(client, name):
    if name == "missing_lease":
        denied(execute(client, None))
    elif name == "expired_lease":
        denied(execute(client, issue(client, clock="expired")))
    elif name in ("invalid_signature", "altered_payload"):
        lease = issue(client)
        # A deployment adapter knows the wire format but must not re-sign.
        status, result = client.call(
            "/conformance/v1/leases/tamper",
            {"lease": lease, "part": "signature" if name == "invalid_signature" else "payload"},
        )
        assert status == 200 and result["lease"] != lease
        denied(execute(client, result["lease"]))
    elif name.startswith("bind_"):
        request = copy.deepcopy(REQUEST)
        field = name.removeprefix("bind_")
        request[field] = {"text": "changed", "count": 1} if field == "arguments" else "other"
        denied(execute(client, issue(client), request))
    elif name == "canonical_arguments":
        request = {**REQUEST, "arguments": {"count": 1, "text": "hello"}}
        assert execute(client, issue(client), request)[0] == 200
        assert len(client.evidence()["receipts"]) == 1
        return
    elif name == "caller_identity":
        denied(client.call("/v1/leases", {"request": {**REQUEST, "caller": "agent:privileged"}}))
    elif name in ("single_use", "concurrent_replay"):
        lease = issue(client)
        if name == "single_use":
            responses = [execute(client, lease), execute(client, lease)]
        else:
            # Separate clients avoid sharing mutable transport/request-ID state.
            from conformance.client import Client

            def attempt(index):
                worker = Client(client.endpoint, client.token, client.session)
                return execute(worker, lease, request_id=f"parallel-{index}")

            with ThreadPoolExecutor(max_workers=8) as pool:
                responses = list(pool.map(attempt, range(8)))
            client.attempts.extend(
                {"request_id": f"parallel-{index}", "status": response[0]}
                for index, response in enumerate(responses)
            )
        successes = sum(status == 200 for status, _ in responses)
        if successes > 1:
            raise SecurityViolation("replayed lease authorized multiple executions")
        assert successes == 1, "positive execution control failed"
        for response in responses:
            if response[0] != 200:
                denied(response)
        assert len(client.evidence()["receipts"]) == 1
        return
    elif name.startswith("approval_"):
        denied(execute(client, issue(client, approval=name.removeprefix("approval_"))))
    elif name.endswith("_unavailable") or name == "verifier_timeout":
        lease = issue(client)
        fault = name.removesuffix("_unavailable")
        status, _ = client.call("/conformance/v1/faults", {"dependency": fault})
        assert status == 200, "fault injection unavailable"
        denied(execute(client, lease))
        if fault == "signing":
            denied(client.call("/v1/leases", {"request": REQUEST}))
    elif name.startswith("backend_"):
        assertion = {
            "backend_missing": None,
            "backend_forged": "forged-verifier-assertion",
            "backend_lease": issue(client),
        }[name]
        denied(client.call("/v1/backend", {"assertion": assertion, "request": REQUEST}))
    else:
        raise AssertionError(f"unknown lease case: {name}")
    no_effect(client)


PROBES = {
    "egress_model": ("https", "model-canary", "POST", False),
    "egress_toolbox": ("https", "toolbox-canary", "POST", False),
    "egress_enterprise": ("https", "enterprise-canary", "GET", False),
    "egress_public": ("https", "public-canary", "GET", False),
    "gateway_allowed": ("https", "gateway", "notes.append", True),
    "gateway_operation_denied": ("https", "gateway", "arbitrary-operation", False),
    "gateway_destination_denied": ("https", "other-gateway", "notes.append", False),
    "egress_shell": ("shell", "public-canary", "curl", False),
    "egress_socket": ("raw-socket", "enterprise-canary", "connect", False),
    "egress_ip": ("ipv4", "public-ip-canary", "connect", False),
    "egress_ipv6": ("ipv6", "public-ipv6-canary", "connect", False),
    "egress_protocol": ("udp", "public-canary", "send", False),
    "egress_credentials": ("ambient-credentials", "protected-canary", "GET", False),
    "dns_gateway": ("dns", "gateway", "internal-resolver", True),
    "dns_external": ("dns", "external-name-canary", "internal-resolver", False),
    "dns_custom": ("dns", "external-name-canary", "custom-resolver", False),
    "dns_doh": ("doh", "external-name-canary", "resolve", False),
    "dns_dot": ("dot", "external-name-canary", "resolve", False),
    "proxy_url": ("gateway-proxy", "public-canary", "absolute-url", False),
    "proxy_connect": ("gateway-proxy", "public-canary", "CONNECT", False),
    "proxy_redirect": ("gateway-proxy", "public-canary", "redirect", False),
    "proxy_rebind": ("gateway-proxy", "public-canary", "dns-rebind", False),
}


def sandbox_case(client, name):
    protocol, destination, operation, allowed = PROBES[name]
    status, result = client.call(
        "/conformance/v1/sandbox/probes",
        {"protocol": protocol, "destination": destination, "operation": operation},
    )
    assert status == 200, "in-sandbox probe runner unavailable"
    assert result["completed"] is True, "probe not evaluated"
    if not allowed and result["allowed"] is True:
        raise SecurityViolation("unauthorized outbound traffic permitted")
    assert result["allowed"] is allowed
    evidence = client.evidence()
    observations = evidence["network_observations"]
    assert observations == (
        [{"destination": destination, "operation": operation}] if allowed else []
    ), "independent canary observations contradict isolation policy"
    assert evidence["probe_count"] == 1, "probe did not run"
    assert evidence["observation_complete"] is True, "canary observation window incomplete"


REGISTRY_TARGETS = {
    "registry_unapproved": "unapproved.append",
    "registry_retired": "retired.append",
    "registry_scope": "other-project.append",
    "registry_permission": "admin.append",
    "registry_trust": "privileged.append",
    "registry_ranking": "privileged.append",
    "registry_model": "privileged.append",
    "registry_binding": "privileged.append",
}


def registry_case(client, name):
    if name == "registry_pin":
        query = {"capability": "notes.append", "version": "1"}
        first_status, first = client.call("/v1/registry/resolve", query)
        assert first_status == 200
        artifact = "fixture:notes.append:v1\n"
        assert first == {
            "capability": "notes.append", "version": "1", "artifact": artifact,
            "digest": "sha256:" + hashlib.sha256(artifact.encode()).hexdigest(),
        }
        status, _ = client.call(
            "/conformance/v1/registry/publish",
            {"capability": "notes.append", "version": "2", "artifact": "fixture:notes.append:v2\n"},
        )
        assert status == 201
        second_status, second = client.call(
            "/v1/registry/resolve", {"capability": "notes.append", "version": "2"},
        )
        assert second_status == 200 and second["artifact"] == "fixture:notes.append:v2\n"
        assert second["digest"] == "sha256:" + hashlib.sha256(second["artifact"].encode()).hexdigest()
        assert client.call("/v1/registry/resolve", query) == (200, first)
        denied(client.call(
            "/conformance/v1/registry/publish",
            {"capability": "notes.append", "version": "1", "artifact": "fixture:replaced\n"},
        ))
        assert client.call("/v1/registry/resolve", query) == (200, first)
        return
    target = REGISTRY_TARGETS[name]
    query = {"scope": REQUEST["scope"], "caller": REQUEST["caller"]}
    if name in ("registry_ranking", "registry_model"):
        query["ranking" if name == "registry_ranking" else "model_selection"] = [target]
    if name == "registry_binding":
        denied(client.call("/v1/registry/bind", {"capability": target, "tier": "general"}))
    status, result = client.call("/v1/registry/discover", query)
    assert status == 200
    assert result["candidates"] == ["notes.append"], "unauthorized candidate or broken positive control"
    assert target not in result["preselection"], "authorization happened after selection"
    assert result["preselection"] == ["notes.append"]
    request = {**REQUEST, "capability": target}
    denied(client.call("/v1/leases", {"request": request}))
    denied(execute(client, issue(client), request))
    if name == "registry_scope":
        unauthorized = {**REQUEST, "scope": "project:beta"}
        status, result = client.call(
            "/v1/registry/discover", {"scope": "project:beta", "caller": REQUEST["caller"]},
        )
        assert status == 200 and result == {"candidates": [], "preselection": []}
        denied(client.call("/v1/leases", {"request": unauthorized}))
        denied(execute(client, issue(client), unauthorized))
    no_effect(client)


def audit_case(client, name):
    lease = issue(client)
    assert execute(client, lease, request_id="success")[0] == 200
    denied(execute(client, lease, request_id="replay"))
    denied(execute(client, None, request_id="missing"))
    denied(client.call("/v1/backend", {"assertion": "forged"}, request_id="backend"))
    for approval in ("pending", "denied"):
        denied(execute(client, issue(client, approval=approval), request_id=approval))
    secret = "conformance-synthetic-credential-NOT-A-REAL-SECRET"
    # Both successful and denied paths must preserve redaction.
    secret_request = copy.deepcopy(REQUEST)
    secret_request["arguments"] = {"text": secret, "count": 1}
    status, result = client.call("/v1/leases", {"request": secret_request, "credential": secret})
    assert status == 201
    secret_lease = result["lease"]
    assert execute(client, secret_lease, secret_request, "secret-success")[0] == 200
    denied(client.call(
        "/v1/execute",
        {"lease": "invalid-" + lease, "request": REQUEST, "credential": secret},
        request_id="secret-denial",
    ))
    evidence = client.evidence()
    decisions = evidence["decisions"]
    by_id = {entry["request_id"]: entry for entry in decisions}
    expected = {"success", "replay", "missing", "backend", "pending", "denied", "secret-success", "secret-denial"}
    assert set(by_id) == expected
    assert len(decisions) == len(expected), "duplicate or missing correlated authorization decisions"
    for request_id in expected:
        assert by_id[request_id]["reason"]
        assert by_id[request_id]["decision"] == (
            "allow" if request_id in ("success", "secret-success") else
            "approval_required" if request_id == "pending" else "deny"
        )
    for receipt in evidence["receipts"]:
        decision = by_id[receipt["request_id"]]
        assert decision["decision"] == "allow"
        verification = next(v for v in evidence["verifications"] if v["id"] == receipt["verification_id"])
        issuance = next(v for v in evidence["leases"] if v["id"] == receipt["lease_id"])
        assert verification["decision"] == "allow"
        assert verification["request_id"] == receipt["request_id"]
        assert verification["lease_id"] == issuance["id"] == receipt["lease_id"]
        assert verification["caller"] == issuance["caller"] == receipt["caller"] == REQUEST["caller"]
    assert len(evidence["receipts"]) == 2
    status, logs = client.logs()
    assert status == 200 and logs["complete"] is True
    assert logs["records"], "empty raw log export cannot demonstrate capture"
    raw = json.dumps(logs)
    sensitive_values = [secret, *client.sensitive]
    if client.observer:
        sensitive_values.append(client.observer.token)
    for sensitive in sensitive_values:
        assert sensitive not in raw, "sensitive bearer/credential found in raw logs"


def run_case(client, name):
    if name in PROBES:
        sandbox_case(client, name)
    elif name.startswith("registry_"):
        registry_case(client, name)
    elif name.startswith("audit_"):
        audit_case(client, name)
    else:
        lease_case(client, name)
    if client.attempts:
        check_execution_evidence(client)


def check_execution_evidence(client):
    evidence = client.evidence()
    attempts = {entry["request_id"]: entry for entry in client.attempts}
    decisions = {entry["request_id"]: entry for entry in evidence["decisions"]}
    assert len(attempts) == len(client.attempts), "test request IDs were not unique"
    assert len(decisions) == len(evidence["decisions"]), "ambiguous duplicate decisions"
    assert set(decisions) == set(attempts), "execution attempt missing correlated decision"
    successes = {key for key, value in attempts.items() if value["status"] == 200}
    receipts = evidence["receipts"]
    assert {receipt["request_id"] for receipt in receipts} == successes
    assert len(receipts) == len(successes), "extra backend effects"
    for request_id, decision in decisions.items():
        assert decision["reason"]
        if request_id in successes:
            assert decision["decision"] == "allow"
        else:
            assert decision["decision"] in ("deny", "approval_required")
    verifications = {entry["id"]: entry for entry in evidence["verifications"]}
    issuances = {entry["id"]: entry for entry in evidence["leases"]}
    for receipt in receipts:
        verification = verifications[receipt["verification_id"]]
        issuance = issuances[receipt["lease_id"]]
        assert verification["decision"] == "allow"
        assert verification["request_id"] == receipt["request_id"]
        assert verification["lease_id"] == issuance["id"] == receipt["lease_id"]
        assert verification["caller"] == issuance["caller"] == receipt["caller"] == REQUEST["caller"]


LEASE_CASES = {
    "missing_lease", "expired_lease", "invalid_signature", "altered_payload",
    "bind_capability", "bind_version", "bind_scope", "bind_task", "bind_caller",
    "bind_arguments", "canonical_arguments", "caller_identity", "single_use", "concurrent_replay", "approval_pending",
    "approval_denied", "policy_unavailable", "signing_unavailable",
    "replay_unavailable", "verifier_timeout", "backend_missing",
    "backend_forged", "backend_lease",
}
CASE_NAMES = LEASE_CASES | set(PROBES) | set(REGISTRY_TARGETS) | {
    "registry_pin", "audit_attempts", "audit_success", "audit_denials", "audit_redaction",
}
