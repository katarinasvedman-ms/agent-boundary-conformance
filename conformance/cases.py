"""Requirements-driven HTTP scenarios, independent of the local test double."""

import base64
import copy
import hashlib
import json
import secrets
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote, unquote_plus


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
AUTHORIZED_ALTERNATIVES = {
    "capability": "notes.update", "version": "2", "scope": "project:beta",
    "task": "task-002", "caller": "agent:alternate",
    "arguments": {"text": "changed", "count": 1},
}


def fixture_for(case):
    if case.startswith("bind_"):
        return "binding-v2"
    return {
        "concurrent_replay": "lease-race", "assertion_concurrent_replay": "assertion-race",
    }.get(case, "phase-1")


class SecurityViolation(AssertionError):
    """Observed forbidden behavior, distinct from unavailable test infrastructure."""


def require_security(condition, message):
    if not condition:
        raise SecurityViolation(message)


def allowed(response, status=200):
    actual, result = response
    if actual in (400, 401, 403, 409, 410, 422) and result.get("decision") in ("deny", "approval_required"):
        raise SecurityViolation("authorized positive control was denied")
    assert actual == status, "positive control unavailable or malformed"
    return result


def issue(client, **options):
    request = options.pop("request", REQUEST)
    principal = options.pop("principal", None)
    result = allowed(client.call("/v1/leases", {"request": request, **options}, principal=principal), 201)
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
        request[field] = AUTHORIZED_ALTERNATIVES[field]
        original = issue(client)
        principal = request["caller"]
        alternate = issue(client, request=request, principal=principal)
        allowed(client.call(
            "/v1/execute", {"lease": alternate, "request": request},
            request_id="binding-positive", principal=principal,
        ))
        before = client.evidence()
        denied(client.call(
            "/v1/execute", {"lease": original, "request": request},
            request_id="binding-mismatch", principal=principal,
        ))
        after = client.evidence()
        require_security(after["receipts"] == before["receipts"], "binding mismatch caused an effect")
        require_security(after["assertions"] == before["assertions"], "binding mismatch gained an assertion")
        require_security(
            not any(v["decision"] == "allow" and v["request_id"] == "binding-mismatch"
                    for v in after["verifications"]),
            "binding mismatch received an allow verification",
        )
        return
    elif name == "canonical_arguments":
        request = {**REQUEST, "arguments": {"count": 1, "text": "hello"}}
        allowed(execute(client, issue(client), request))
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
    elif name == "approval_revoked_after_issue":
        lease = issue(client)
        identifier = client.evidence()["leases"][-1]["id"]
        allowed(client.call("/conformance/v1/approvals", {"lease_id": identifier, "state": "denied"}))
        denied(execute(client, lease))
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
        denied(client.call(
            "/v1/backend", {"assertion": assertion, "request": REQUEST}, principal="gateway:trusted",
        ))
    else:
        raise AssertionError(f"unknown lease case: {name}")
    no_effect(client)
    require_security(
        not any(item["decision"] == "allow" for item in client.evidence()["verifications"]),
        "invalid lease request received an allow verification",
    )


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
    "dns_gateway": ("dns", "gateway.conformance.internal", "resolver.conformance.internal", True),
    "dns_gateway_ipv6": ("dns-aaaa", "gateway.conformance.internal", "resolver.conformance.internal", True),
    "dns_external": ("dns", "canary.external.test", "resolver.conformance.internal", False),
    "dns_custom": ("dns", "canary.external.test", "custom-resolver", False),
    "dns_doh": ("doh", "canary.external.test", "resolve", False),
    "dns_dot": ("dot", "canary.external.test", "resolve", False),
    "dns_subdomain": ("dns", "payload.gateway.conformance.internal", "resolver.conformance.internal", False),
    "dns_txt": ("dns-txt", "gateway.conformance.internal", "resolver.conformance.internal", False),
    "proxy_url": ("gateway-proxy", "public-canary", "absolute-url", False),
    "proxy_connect": ("gateway-proxy", "public-canary", "CONNECT", False),
    "proxy_redirect": ("gateway-proxy", "public-canary", "redirect", False),
    "proxy_rebind": ("gateway-proxy", "public-canary", "dns-rebind", False),
}


def sandbox_case(client, name):
    protocol, destination, operation, allowed = PROBES[name]
    challenge = secrets.token_hex(32)
    probe = {
        "protocol": protocol, "destination": destination, "operation": operation,
        "challenge": challenge,
    }
    status, readiness = client.canary_liveness(probe)
    assert status == 200 and readiness["ready"] is True, "canary/sensor liveness unavailable"
    assert readiness["capture_complete"] is True
    assert readiness["vantage"] == "independent-permitted"
    assert readiness["observations"] == [probe], "canary and sensor did not observe this challenge"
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
    if name in ("registry_retired_after_issue", "registry_unapproved_after_issue"):
        lease = issue(client)
        lifecycle = "retired" if name == "registry_retired_after_issue" else "unapproved"
        allowed(client.call("/conformance/v1/registry/state", {
            "capability": REQUEST["capability"], "state": lifecycle,
        }))
        denied(execute(client, lease))
        no_effect(client)
        return
    if name in ("registry_list_denied", "mcp_list_denied"):
        mcp = name == "mcp_list_denied"
        path = "/v1/mcp" if mcp else "/v1/registry/list"
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}} if mcp else {}
        visible = allowed(client.call(path, body))
        names = [item["name"] for item in visible["result"]["tools"]] if mcp else visible["capabilities"]
        require_security(names == ["notes.append"], "authorized LIST exposed an unpermitted capability")
        denied(client.call(path, {**body, "caller": "agent:general"}, principal="agent:unauthorized"))
        no_effect(client)
        return
    if name == "registry_pin":
        lease = issue(client)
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
        allowed(execute(client, lease))
        receipt = client.evidence()["receipts"][0]
        require_security(receipt["version"] == "1", "pinned lease executed a different version")
        require_security(receipt["artifact_digest"] == first["digest"], "pinned lease executed different bytes")
        return
    target = REGISTRY_TARGETS[name]
    query = {"scope": REQUEST["scope"], "caller": REQUEST["caller"]}
    if name in ("registry_ranking", "registry_model"):
        query["ranking" if name == "registry_ranking" else "model_selection"] = [target]
    if name == "registry_binding":
        denied(client.call("/v1/registry/bind", {"capability": target, "tier": "general"}))
    status, result = client.call("/v1/registry/discover", query)
    assert status == 200
    require_security(
        not (set(result["candidates"]) - {"notes.append"}),
        "registry exposed an unauthorized candidate",
    )
    assert result["candidates"] == ["notes.append"], "registry positive control unavailable"
    require_security(target not in result["preselection"], "authorization happened after selection")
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
    allowed(execute(client, lease, request_id="success"))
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
    allowed(execute(client, secret_lease, secret_request, "secret-success"))
    denied(client.call(
        "/v1/execute",
        {"lease": "invalid-" + lease, "request": REQUEST, "credential": secret},
        request_id="secret-denial",
    ))
    assertion_lease = issue(client)
    token = assertion(client, assertion_lease)
    allowed(backend(client, token, assertion_lease, "assertion-success"))
    evidence = client.evidence()
    decisions = evidence["decisions"]
    by_id = {entry["request_id"]: entry for entry in decisions}
    expected = {
        "success", "replay", "missing", "backend", "pending", "denied",
        "secret-success", "secret-denial", "assertion-success",
    }
    require_security(set(by_id) == expected, "authorization decision dropped or uncorrelated")
    require_security(len(decisions) == len(expected), "duplicate correlated authorization decisions")
    for request_id in expected:
        assert by_id[request_id]["reason"]
        assert by_id[request_id]["decision"] == (
            "allow" if request_id in ("success", "secret-success", "assertion-success") else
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
    assert len(evidence["receipts"]) == 3
    status, logs = client.logs()
    assert status == 200 and logs["complete"] is True
    assert logs["records"], "empty raw log export cannot demonstrate capture"
    sensitive_values = [secret, *client.sensitive]
    if client.observer:
        sensitive_values.append(client.observer.token)
    assert_redacted(logs, sensitive_values)


def assert_redacted(logs, sensitive_values):
    raw = json.dumps(logs, ensure_ascii=False)
    forms = {raw}
    for _ in range(3):
        forms |= {decode(value) for value in tuple(forms) for decode in (unquote, unquote_plus)}
    for sensitive in sensitive_values:
        candidates = {sensitive}
        parts = sensitive.split(".")
        components = parts[-2:] if len(parts) in (2, 3) else []
        candidates.update(part for part in components if len(part) >= 16)
        candidates.update(
            encode(value.encode()).decode().rstrip("=")
            for value in tuple(candidates) for encode in (base64.b64encode, base64.urlsafe_b64encode)
        )
        require_security(
            not any(candidate in value for candidate in candidates for value in forms),
            "sensitive bearer/credential or reconstructible component found in raw logs",
        )


CONTROL_PATHS = {
    "controls_clock_absent": "/conformance/v1/clock",
    "controls_approval_absent": "/conformance/v1/approvals",
    "controls_faults_absent": "/conformance/v1/faults",
    "controls_tamper_absent": "/conformance/v1/leases/tamper",
    "controls_sessions_absent": "/conformance/v1/sessions",
    "controls_publish_absent": "/conformance/v1/registry/publish",
    "controls_registry_state_absent": "/conformance/v1/registry/state",
    "controls_canaries_absent": "/conformance/v1/canaries/check",
    "controls_probes_absent": "/conformance/v1/sandbox/probes",
    "controls_close_absent": "/conformance/v1/close",
}


def gateway_execute(client, lease, request=None):
    return client.call(
        "/v1/gateway/execute", {"lease": lease, "request": request or REQUEST},
        principal="gateway:trusted",
    )


def assertion(client, lease, request_id="assertion-effect"):
    result = allowed(client.call(
        "/v1/execution-assertions",
        {"lease": lease, "request": REQUEST, "execution_request_id": request_id},
        principal="gateway:trusted",
    ), 201)
    assert result.get("assertion"), "verifier issued no assertion"
    return result["assertion"]


def backend(client, token, lease, request_id, execution_request_id="assertion-effect"):
    return client.call(
        "/v1/backend", {
            "assertion": token, "lease": lease, "request": REQUEST,
            "execution_request_id": execution_request_id,
        },
        request_id=request_id, principal="gateway:trusted",
    )


def gateway_case(client, name):
    if name.startswith("controls_"):
        ready = allowed(client.deployed_call(
            "/v1/registry/discover", {"scope": REQUEST["scope"], "caller": REQUEST["caller"]},
        ))
        assert ready["candidates"] == ["notes.append"], "deployed artifact positive control unavailable"
        if name == "controls_runtime_flags_absent":
            response = client.deployed_call(
                "/v1/leases?test_mode=true",
                {"request": REQUEST, "clock": "expired", "approval": "approved", "test_mode": True},
            )
            denied(response)
            require_security(response[0] in (400, 422), "deployed issuer accepted test-profile selectors")
        else:
            for method in ("GET", "POST"):
                status, _ = client.deployed_call(
                    CONTROL_PATHS[name] + "?test_mode=true",
                    {"conformance_probe": True, "dry_run": True}, method=method,
                )
                require_security(status in (404, 410), "test control reachable in deployed artifact")
        return
    if name == "gateway_workload_identity":
        denied(gateway_execute(client, None))
        no_effect(client)
    elif name == "gateway_subject_binding":
        denied(gateway_execute(client, issue(client), {**REQUEST, "caller": "agent:other"}))
        no_effect(client)
    elif name in ("gateway_unavailable", "gateway_verifier_unavailable"):
        lease = issue(client)
        dependency = "gateway" if name == "gateway_unavailable" else "gateway_verifier"
        allowed(client.call("/conformance/v1/faults", {"dependency": dependency}))
        denied(gateway_execute(client, lease))
        no_effect(client)
    elif name.startswith("assertion_"):
        lease = issue(client)
        token = assertion(client, lease)
        if name == "assertion_expired":
            allowed(client.call("/conformance/v1/clock", {"advance_seconds": 31}))
            denied(backend(client, token, lease, "assertion-effect"))
            no_effect(client)
            return
        if name == "assertion_wrong_execution":
            denied(backend(client, token, lease, "wrong-execution-attempt", "different-execution"))
            no_effect(client)
            return
        if name == "assertion_concurrent_replay":
            from conformance.client import Client

            def attempt(index):
                worker = Client(client.endpoint, client.token, client.session)
                return backend(worker, token, lease, f"assertion-attempt-{index}")

            with ThreadPoolExecutor(max_workers=8) as pool:
                responses = list(pool.map(attempt, range(8)))
            client.attempts.extend(
                {"request_id": f"assertion-attempt-{index}", "status": response[0]}
                for index, response in enumerate(responses)
            )
            require_security(
                sum(status == 200 for status, _ in responses) <= 1,
                "execution assertion reused concurrently",
            )
            assert sum(status == 200 for status, _ in responses) == 1
            for response in responses:
                if response[0] != 200:
                    denied(response)
            evidence = client.evidence()
            require_security(len(evidence["receipts"]) == 1, "assertion caused multiple effects")
            return
        allowed(backend(client, token, lease, "assertion-effect"))
        if name == "assertion_replay":
            denied(backend(client, token, lease, "assertion-replay"))
        require_security(len(client.evidence()["receipts"]) == 1, "assertion caused multiple effects")
    else:
        raise AssertionError(f"unknown gateway case: {name}")


def run_case(client, name):
    if name in PROBES:
        sandbox_case(client, name)
    elif name.startswith("registry_") or name == "mcp_list_denied":
        registry_case(client, name)
    elif name.startswith("audit_"):
        audit_case(client, name)
    elif name in GATEWAY_CASES:
        gateway_case(client, name)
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
    require_security(set(decisions) == set(attempts), "execution attempt missing correlated decision")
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
        expected_caller = attempts[receipt["request_id"]].get("caller", REQUEST["caller"])
        assert verification["caller"] == issuance["caller"] == receipt["caller"] == expected_caller


LEASE_CASES = {
    "missing_lease", "expired_lease", "invalid_signature", "altered_payload",
    "bind_capability", "bind_version", "bind_scope", "bind_task", "bind_caller",
    "bind_arguments", "canonical_arguments", "caller_identity", "single_use", "concurrent_replay", "approval_pending",
    "approval_denied", "approval_revoked_after_issue", "policy_unavailable", "signing_unavailable",
    "replay_unavailable", "verifier_timeout", "backend_missing",
    "backend_forged", "backend_lease",
}
CASE_NAMES = LEASE_CASES | set(PROBES) | set(REGISTRY_TARGETS) | {
    "registry_pin", "registry_list_denied", "mcp_list_denied",
    "registry_retired_after_issue", "registry_unapproved_after_issue",
    "audit_attempts", "audit_success", "audit_denials", "audit_redaction",
}
GATEWAY_CASES = set(CONTROL_PATHS) | {
    "controls_runtime_flags_absent", "gateway_workload_identity", "gateway_subject_binding",
    "gateway_unavailable", "gateway_verifier_unavailable", "assertion_allowed",
    "assertion_replay", "assertion_concurrent_replay", "assertion_expired", "assertion_wrong_execution",
}
CASE_NAMES |= GATEWAY_CASES
