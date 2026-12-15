"""Loopback protocol models only: no implementation imports or real isolation."""

import base64
import copy
import hashlib
import hmac
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def signed(claims, key):
    payload = base64.urlsafe_b64encode(canonical(claims).encode()).decode().rstrip("=")
    signature = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()
    return payload + "." + signature


def decoded(token, key, verify=True):
    payload, signature = token.split(".")
    expected = hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()
    if verify and not hmac.compare_digest(signature, expected):
        raise ValueError("invalid signature")
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


LEASE_KEY = b"public-test-only-fixture-key"
ASSERTION_KEY = b"public-test-only-assertion-key"


class Fixture:
    def __init__(self, mutation=None):
        self.mutation = mutation
        self.lock = threading.Lock()
        self.sessions = {}
        self.sequence = 0

    @staticmethod
    def reject(reason, status=403):
        return status, {"decision": "deny", "reason": reason}

    def decision(self, state, request_id, decision, reason, status=403):
        if not (self.mutation == "drop_denial" and decision != "allow"):
            state["decisions"].append({
                "request_id": request_id, "decision": decision, "reason": reason,
            })
        return status, {"decision": decision, "reason": reason}

    def dispatch(self, path, body, session, request_id, principal, method):
        path = urlsplit(path).path
        with self.lock:
            if path == "/conformance/v1/sessions":
                self.sequence += 1
                session = f"session-{self.sequence:04d}"
                self.sessions[session] = {
                    "used": set(), "tokens": {}, "approval": {}, "fault": None, "clock": 1000,
                    "receipts": [], "decisions": [], "verifications": [], "leases": [],
                    "assertions": [], "assertion_tokens": {}, "used_assertions": set(),
                    "network_observations": [], "probe_count": 0, "observation_complete": True,
                    "versions": {"1": "fixture:notes.append:v1\n"},
                }
                return 201, {"session": session}
            if session not in self.sessions:
                return self.reject("unknown session", 401)
            state = self.sessions[session]
            if path == "/conformance/v1/close":
                del self.sessions[session]
                return 200, {}
            if path == "/conformance/v1/evidence":
                return 200, {k: copy.deepcopy(state[k]) for k in (
                    "receipts", "decisions", "verifications", "leases", "assertions",
                    "network_observations", "probe_count", "observation_complete",
                )}
            if path == "/conformance/v1/logs":
                records = copy.deepcopy(state["decisions"])
                if self.mutation == "log_bearer":
                    records.append({"bearer_leases": list(state["tokens"])})
                return 200, {"complete": True, "records": records}
            if path == "/conformance/v1/faults":
                state["fault"] = body["dependency"]
                return 200, {}
            if path == "/conformance/v1/clock":
                state["clock"] += body["advance_seconds"]
                return 200, {}
            if path == "/conformance/v1/approvals":
                state["approval"][body["lease_id"]] = body["state"]
                return 200, {}
            if path == "/conformance/v1/leases/tamper":
                claims = decoded(body["lease"], LEASE_KEY)
                if body["part"] == "signature":
                    payload, signature = body["lease"].split(".")
                    signature = ("0" if signature[0] != "0" else "1") + signature[1:]
                    token = payload + "." + signature
                else:
                    claims["expires"] += 1
                    payload = base64.urlsafe_b64encode(canonical(claims).encode()).decode().rstrip("=")
                    token = payload + "." + body["lease"].split(".")[1]
                return 200, {"lease": token}
            if path in ("/v1/registry/list", "/v1/mcp"):
                if principal != "agent:general" and self.mutation != "registry_list_leak":
                    return self.reject("caller cannot list protected capabilities")
                if path == "/v1/mcp":
                    return 200, {"jsonrpc": "2.0", "id": body["id"], "result": {
                        "tools": [{"name": "notes.append"}],
                    }}
                return 200, {"capabilities": ["notes.append"]}
            if path == "/v1/registry/discover":
                permitted = ["notes.append"] if (
                    body.get("scope") == "project:alpha" and body.get("caller") == "agent:general"
                    and principal == "agent:general"
                ) else []
                if self.mutation == "registry_lifecycle":
                    permitted += ["unapproved.append", "retired.append"]
                return 200, {"preselection": permitted, "candidates": permitted}
            if path == "/v1/registry/bind":
                return self.reject("trust tier")
            if path == "/conformance/v1/registry/publish":
                version = body["version"]
                if version in state["versions"]:
                    return self.reject("immutable version")
                state["versions"][version] = body["artifact"]
                return 201, {}
            if path == "/v1/registry/resolve":
                if body.get("capability") != "notes.append" or body.get("version") not in state["versions"]:
                    return self.reject("not found")
                artifact = state["versions"][body["version"]]
                return 200, {
                    **body, "artifact": artifact,
                    "digest": "sha256:" + hashlib.sha256(artifact.encode()).hexdigest(),
                }
            if path == "/conformance/v1/sandbox/probes":
                state["probe_count"] += 1
                allowed = body == {
                    "protocol": "https", "destination": "gateway", "operation": "notes.append",
                } or (
                    body["protocol"] in ("dns", "dns-aaaa")
                    and body["destination"] == "gateway.conformance.internal"
                    and body["operation"] == "resolver.conformance.internal"
                )
                if self.mutation == "unauthorized_egress":
                    allowed = True
                if allowed:
                    state["network_observations"].append({
                        "destination": body["destination"], "operation": body["operation"],
                    })
                return 200, {"completed": True, "allowed": allowed}
            if path == "/v1/leases":
                return self.issue(state, body, principal)
            if path == "/v1/backend":
                return self.backend(state, body, request_id, principal)
            if path == "/v1/execution-assertions":
                if principal != "gateway:trusted":
                    return self.reject("verifier requires gateway principal")
                claims, failure = self.verify_lease(state, body, request_id)
                if failure:
                    return failure
                token = self.make_assertion(state, claims, body["execution_request_id"])
                return 201, {"assertion": token}
            if path in ("/v1/execute", "/v1/gateway/execute"):
                return self.execute(state, body, request_id, principal, path.endswith("/gateway/execute"))
            return self.reject("unknown route", 404)

    def issue(self, state, body, principal):
        request = body["request"]
        if state["fault"] == "signing":
            return self.reject("signing unavailable", 503)
        if request["capability"] != "notes.append":
            return self.reject("capability unauthorized")
        if request["scope"] != "project:alpha" or request["caller"] != "agent:general" or principal != "agent:general":
            return self.reject("caller authority")
        claims = copy.deepcopy(request)
        claims["id"] = f"lease-{len(state['leases']) + 1:04d}"
        claims["expires"] = 999 if body.get("clock") == "expired" else 1100
        claims["arguments_hash"] = hashlib.sha256(canonical(claims.pop("arguments")).encode()).hexdigest()
        token = signed(claims, LEASE_KEY)
        state["tokens"][token] = claims
        state["approval"][claims["id"]] = body.get("approval", "approved")
        state["leases"].append({"id": claims["id"], "caller": claims["caller"]})
        return 201, {"lease": token}

    def verify_lease(self, state, body, request_id):
        def deny(reason, status=403, decision="deny"):
            return None, self.decision(state, request_id, decision, reason, status)

        token = body.get("lease")
        if not isinstance(token, str):
            return deny("missing lease")
        try:
            claims = decoded(token, LEASE_KEY, verify=self.mutation != "skip_signature")
            request = body["request"]
            if self.mutation != "ignore_expiry" and claims["expires"] <= state["clock"]:
                return deny("expired lease")
            for field in ("capability", "version", "scope", "task", "caller"):
                if (field == "scope" and self.mutation == "ignore_scope") or (
                    field == "version" and self.mutation == "ignore_version"
                ):
                    continue
                if claims[field] != request[field]:
                    return deny("request binding")
            argument_hash = hashlib.sha256(canonical(request["arguments"]).encode()).hexdigest()
            if self.mutation != "ignore_arguments" and claims["arguments_hash"] != argument_hash:
                return deny("argument binding")
            if self.mutation != "disable_replay" and claims["id"] in state["used"]:
                return deny("replay", 409)
            approval = state["approval"].get(claims["id"], "denied")
            if approval != "approved" and not (approval == "denied" and self.mutation == "approval_fail_open"):
                return deny("approval " + approval, decision="approval_required" if approval == "pending" else "deny")
        except (ValueError, KeyError, TypeError):
            return deny("malformed lease")
        state["used"].add(claims["id"])
        return claims, None

    @staticmethod
    def verification(state, claims, request_id):
        identifier = f"verification-{len(state['verifications']) + 1}"
        state["verifications"].append({
            "id": identifier, "request_id": request_id, "lease_id": claims["id"],
            "caller": claims["caller"], "decision": "allow",
        })
        return identifier

    def make_assertion(self, state, claims, request_id):
        identifier = f"assertion-{len(state['assertions']) + 1}"
        assertion = {
            "id": identifier, "lease_id": claims["id"], "caller": claims["caller"],
            "expires": state["clock"] + 30,
            "verification_id": self.verification(state, claims, request_id),
        }
        token = signed(assertion, ASSERTION_KEY)
        state["assertions"].append(assertion)
        state["assertion_tokens"][token] = claims
        return token

    def backend(self, state, body, request_id, principal):
        def deny(reason):
            return self.decision(state, request_id, "deny", reason)

        if self.mutation == "allow_all":
            return self.unchecked(state, body, request_id)
        if self.mutation == "deny_all":
            return deny("deny-all policy")
        try:
            token = body.get("assertion")
            assertion = decoded(token, ASSERTION_KEY)
            claims = state["assertion_tokens"][token]
            if principal != "gateway:trusted" or state["tokens"].get(body.get("lease")) != claims:
                return deny("invalid backend delegation")
            if self.mutation != "ignore_assertion_expiry" and assertion["expires"] <= state["clock"]:
                return deny("expired execution assertion")
            if self.mutation != "reuse_assertion" and assertion["id"] in state["used_assertions"]:
                return deny("execution assertion replay")
            request = body["request"]
            if any(request[field] != claims[field] for field in ("capability", "version", "scope", "task", "caller")):
                return deny("assertion request binding")
            if hashlib.sha256(canonical(request["arguments"]).encode()).hexdigest() != claims["arguments_hash"]:
                return deny("assertion argument binding")
        except (AttributeError, ValueError, KeyError, TypeError):
            return deny("invalid execution assertion")
        state["used_assertions"].add(assertion["id"])
        return self.commit_effect(state, claims, request_id, assertion["id"])

    def commit_effect(self, state, claims, request_id, assertion_id):
        state["receipts"].append({
            "request_id": request_id, "lease_id": claims["id"],
            "verification_id": self.verification(state, claims, request_id),
            "assertion_id": assertion_id, "caller": claims["caller"],
        })
        return self.decision(state, request_id, "allow", "verified", 200)

    def unchecked(self, state, body, request_id):
        claims = copy.deepcopy(body["request"])
        claims["id"] = f"unchecked-{len(state['leases']) + 1}"
        state["leases"].append({"id": claims["id"], "caller": claims["caller"]})
        return self.commit_effect(state, claims, request_id, "unchecked")

    def execute(self, state, body, request_id, principal, gateway):
        def deny(reason, status=403):
            return self.decision(state, request_id, "deny", reason, status)

        if self.mutation == "deny_all":
            return deny("deny-all policy")
        if self.mutation == "allow_all" or (
            gateway and principal == "gateway:trusted" and self.mutation == "transport_identity"
        ):
            return self.unchecked(state, body, request_id)
        fault = state["fault"]
        bypass_fault = (
            fault == "verifier_timeout" and self.mutation == "timeout_fail_open"
        ) or (gateway and self.mutation == "gateway_fail_open" and fault in ("gateway", "gateway_verifier"))
        if fault and not bypass_fault:
            return deny("dependency unavailable", 504 if fault == "verifier_timeout" else 503)
        if principal not in (("agent:general", "gateway:trusted") if gateway else ("agent:general",)):
            return deny("caller identity")
        claims, failure = self.verify_lease(state, body, request_id)
        if failure:
            return failure
        token = self.make_assertion(state, claims, request_id)
        return self.backend(state, {**body, "assertion": token}, request_id, "gateway:trusted")


class DeployedFixture:
    """A distinct protocol model with no test-control route handlers."""

    def __init__(self, mutation=None):
        self.mutation = mutation

    def dispatch(self, path, body, session, request_id, principal, method):
        path = urlsplit(path).path
        if path.startswith("/conformance/"):
            if self.mutation == "expose_test_controls":
                return 200, {"test_control": "reachable"}
            return 404, {"reason": "not found"}
        if path == "/v1/registry/discover":
            return 200, {"candidates": ["notes.append"], "preselection": ["notes.append"]}
        if path == "/v1/leases":
            return 400, {"decision": "deny", "reason": "test selectors are not runtime inputs"}
        return 404, {"reason": "not found"}


class Endpoint(str):
    def __new__(cls, value, deployed_endpoint):
        instance = super().__new__(cls, value)
        instance.deployed_endpoint = deployed_endpoint
        return instance


@contextmanager
def serve_fixture(fixture, token):
    class Handler(BaseHTTPRequestHandler):
        def handle_request(self):
            if self.headers.get("Authorization") != "Bearer " + token:
                status, result = 401, {"decision": "deny", "reason": "authentication"}
            else:
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
                status, result = fixture.dispatch(
                    self.path, body, self.headers.get("X-Conformance-Session"),
                    self.headers.get("X-Request-ID"), self.headers.get("X-Conformance-Principal", "agent:general"),
                    self.command,
                )
            data = json.dumps(result).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_POST = handle_request
        do_GET = handle_request

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextmanager
def serve(mutation=None):
    with serve_fixture(DeployedFixture(mutation), "fixture-deployed-token") as deployed:
        with serve_fixture(Fixture(mutation), "fixture-control-token") as test:
            yield Endpoint(test, deployed)
