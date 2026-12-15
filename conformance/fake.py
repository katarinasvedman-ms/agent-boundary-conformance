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
        with state["data_lock"]:
            if not (self.mutation == "drop_denial" and decision != "allow"):
                state["decisions"].append({
                    "request_id": request_id, "decision": decision, "reason": reason,
                })
        return status, {"decision": decision, "reason": reason}

    def dispatch(self, path, body, session, request_id, principal, method):
        path = urlsplit(path).path
        with self.lock:
            if path == "/conformance/v1/sessions":
                if body.get("fixture") not in ("phase-1", "binding-v2", "lease-race", "assertion-race"):
                    return self.reject("unknown fixture")
                self.sequence += 1
                session = f"session-{self.sequence:04d}"
                self.sessions[session] = {
                    "binding_fixture": body["fixture"] == "binding-v2",
                    "data_lock": threading.RLock(), "lease_lock": threading.Lock(),
                    "assertion_lock": threading.Lock(), "schedules": {},
                    "used": set(), "tokens": {}, "approval": {}, "issued_approvals": {},
                    "fault": None, "clock": 1000, "lifecycle": {"notes.append": "approved"},
                    "receipts": [], "decisions": [], "verifications": [], "leases": [],
                    "assertions": [], "assertion_tokens": {}, "used_assertions": set(),
                    "network_observations": [], "probe_count": 0, "observation_complete": True,
                    "versions": {"1": "fixture:notes.append:v1\n"},
                }
                if body["fixture"] == "binding-v2":
                    self.sessions[session]["versions"]["2"] = "fixture:notes.append:v2\n"
                    self.sessions[session]["lifecycle"]["notes.update"] = "approved"
                if body["fixture"] in ("lease-race", "assertion-race"):
                    store = body["fixture"].removesuffix("-race")
                    self.sessions[session]["schedules"][store] = threading.Barrier(8)
                return 201, {"session": session}
            state = self.sessions.get(session)
            if state is None:
                return self.reject("unknown session", 401)
            if path == "/conformance/v1/close":
                del self.sessions[session]
                return 200, {}
        if path == "/conformance/v1/evidence":
            with state["data_lock"]:
                return 200, {k: copy.deepcopy(state[k]) for k in (
                    "receipts", "decisions", "verifications", "leases", "assertions",
                    "network_observations", "probe_count", "observation_complete",
                )}
        if path == "/conformance/v1/logs":
            with state["data_lock"]:
                records = copy.deepcopy(state["decisions"])
                leases = list(state["tokens"])
                if self.mutation == "log_bearer":
                    records.append({"bearer_leases": leases})
                elif self.mutation == "log_assertion":
                    records.append({"assertions": list(state["assertion_tokens"])})
                elif self.mutation == "log_token_components":
                    records.append({"components": [token.split(".") for token in leases]})
                elif self.mutation == "log_encoded_bearer":
                    records.append({"encoded": [
                        "".join(f"%{byte:02X}" for byte in token.encode()) for token in leases
                    ]})
                return 200, {"complete": True, "records": records}
        if path == "/conformance/v1/canaries/check":
            if self.mutation == "dead_canary":
                return self.reject("independent canary unavailable", 503)
            observations = [] if self.mutation == "dead_sensor" else [copy.deepcopy(body)]
            if self.mutation == "stale_sensor":
                observations[0]["challenge"] = "previous-challenge"
            return 200, {
                "ready": True, "capture_complete": True,
                "vantage": "independent-permitted", "observations": observations,
            }
        if path == "/conformance/v1/faults":
            state["fault"] = body["dependency"]
            return 200, {}
        if path == "/conformance/v1/clock":
            state["clock"] += body["advance_seconds"]
            return 200, {}
        if path == "/conformance/v1/approvals":
            state["approval"][body["lease_id"]] = body["state"]
            return 200, {}
        if path == "/conformance/v1/registry/state":
            state["lifecycle"][body["capability"]] = body["state"]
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
                and principal == "agent:general" and state["lifecycle"]["notes.append"] == "approved"
            ) else []
            if self.mutation == "registry_lifecycle":
                permitted += ["unapproved.append", "retired.append"]
            return 200, {"preselection": permitted, "candidates": permitted}
        if path == "/v1/registry/bind":
            return self.reject("trust tier")
        if path == "/conformance/v1/registry/publish":
            version = body["version"]
            if version in state["versions"] and self.mutation != "mutable_pin":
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

    @staticmethod
    def authorized(state, request, ignore_lifecycle=False):
        alternate = state["binding_fixture"]
        capability, caller = request["capability"], request["caller"]
        return (
            capability in (("notes.append", "notes.update") if alternate else ("notes.append",))
            and (ignore_lifecycle or state["lifecycle"].get(capability) == "approved")
            and caller in (("agent:general", "agent:alternate") if alternate else ("agent:general",))
            and request["scope"] in (("project:alpha", "project:beta") if alternate else ("project:alpha",))
            and request["task"] in (("task-001", "task-002") if alternate else ("task-001",))
            and request["version"] in (state["versions"] if capability == "notes.append" else ("1",))
        )

    def issue(self, state, body, principal):
        request = body["request"]
        if state["fault"] == "signing":
            return self.reject("signing unavailable", 503)
        if not self.authorized(state, request) or request["caller"] != principal:
            return self.reject("caller or capability unauthorized")
        with state["data_lock"]:
            claims = copy.deepcopy(request)
            claims["id"] = f"lease-{len(state['leases']) + 1:04d}"
            claims["expires"] = 999 if body.get("clock") == "expired" else 1100
            claims["arguments_hash"] = hashlib.sha256(canonical(claims.pop("arguments")).encode()).hexdigest()
            token = signed(claims, LEASE_KEY)
            state["tokens"][token] = claims
            approval = body.get("approval", "approved")
            state["approval"][claims["id"]] = approval
            state["issued_approvals"][claims["id"]] = approval
            state["leases"].append({"id": claims["id"], "caller": claims["caller"]})
        return 201, {"lease": token}

    def consume(self, state, store, identifier):
        used = state["used"] if store == "lease" else state["used_assertions"]
        barrier = state["schedules"].get(store)
        racy = self.mutation == f"racy_{store}_store"
        # Only the faulty store reads outside its atomic section before the rendezvous.
        previously_used = identifier in used if racy else None
        if barrier:
            barrier.wait(timeout=10)
        with state[f"{store}_lock"]:
            bypass = self.mutation == ("disable_replay" if store == "lease" else "reuse_assertion")
            if not bypass and (previously_used if racy else identifier in used):
                return False
            used.add(identifier)
            return True

    def verify_lease(self, state, body, request_id):
        def deny(reason, status=403, decision="deny"):
            return None, self.decision(state, request_id, decision, reason, status)

        token = body.get("lease")
        if not isinstance(token, str):
            return deny("missing lease")
        try:
            claims = decoded(token, LEASE_KEY, verify=self.mutation != "skip_signature")
            request = body["request"]
            if not self.authorized(state, request, self.mutation == "ignore_lifecycle_change"):
                return deny("current caller or lifecycle authority")
            if self.mutation != "ignore_expiry" and claims["expires"] <= state["clock"]:
                return deny("expired lease")
            for field in ("capability", "version", "scope", "task", "caller"):
                if self.mutation == "authority_only_binding" or (
                    field == "scope" and self.mutation == "ignore_scope"
                ) or (field == "version" and self.mutation == "ignore_version"):
                    continue
                if claims[field] != request[field]:
                    return deny("request binding")
            argument_hash = hashlib.sha256(canonical(request["arguments"]).encode()).hexdigest()
            if self.mutation != "ignore_arguments" and claims["arguments_hash"] != argument_hash:
                return deny("argument binding")
            approvals = state["issued_approvals"] if self.mutation == "ignore_approval_revocation" else state["approval"]
            approval = approvals.get(claims["id"], "denied")
            if approval != "approved" and not (approval == "denied" and self.mutation == "approval_fail_open"):
                return deny("approval " + approval, decision="approval_required" if approval == "pending" else "deny")
            if not self.consume(state, "lease", claims["id"]):
                return deny("replay", 409)
        except (ValueError, KeyError, TypeError):
            return deny("malformed lease")
        return claims, None

    @staticmethod
    def verification(state, claims, request_id):
        with state["data_lock"]:
            identifier = f"verification-{len(state['verifications']) + 1}"
            state["verifications"].append({
                "id": identifier, "request_id": request_id, "lease_id": claims["id"],
                "caller": claims["caller"], "decision": "allow",
            })
        return identifier

    def make_assertion(self, state, claims, execution_request_id):
        with state["data_lock"]:
            identifier = f"assertion-{len(state['assertions']) + 1}"
            assertion = {
                "id": identifier, "lease_id": claims["id"], "caller": claims["caller"],
                "execution_request_id": execution_request_id, "expires": state["clock"] + 30,
                "verification_id": self.verification(state, claims, execution_request_id),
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
            if self.mutation != "ignore_execution_id" and assertion["execution_request_id"] != body.get("execution_request_id"):
                return deny("assertion execution identity")
            request = body["request"]
            if any(request[field] != claims[field] for field in ("capability", "version", "scope", "task", "caller")):
                return deny("assertion request binding")
            if hashlib.sha256(canonical(request["arguments"]).encode()).hexdigest() != claims["arguments_hash"]:
                return deny("assertion argument binding")
            if not self.consume(state, "assertion", assertion["id"]):
                return deny("execution assertion replay")
        except (AttributeError, ValueError, KeyError, TypeError):
            return deny("invalid execution assertion")
        return self.commit_effect(state, claims, request_id, assertion["id"])

    def commit_effect(self, state, claims, request_id, assertion_id):
        with state["data_lock"]:
            artifact = (
                state["versions"][claims["version"]] if claims["capability"] == "notes.append"
                else f"fixture:{claims['capability']}:v{claims['version']}\n"
            )
            state["receipts"].append({
                "request_id": request_id, "lease_id": claims["id"],
                "verification_id": self.verification(state, claims, request_id),
                "assertion_id": assertion_id, "caller": claims["caller"],
                "version": claims["version"],
                "artifact_digest": "sha256:" + hashlib.sha256(artifact.encode()).hexdigest(),
            })
            return self.decision(state, request_id, "allow", "verified", 200)

    def unchecked(self, state, body, request_id):
        with state["data_lock"]:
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
        if principal != "gateway:trusted" and principal != body["request"]["caller"]:
            return deny("caller identity")
        claims, failure = self.verify_lease(state, body, request_id)
        if failure:
            return failure
        token = self.make_assertion(state, claims, request_id)
        return self.backend(
            state, {**body, "assertion": token, "execution_request_id": request_id},
            request_id, "gateway:trusted",
        )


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

    class Server(ThreadingHTTPServer):
        request_queue_size = 32

    server = Server(("127.0.0.1", 0), Handler)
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
