"""Local protocol simulator, not Agent Boundary or evidence of real isolation.

The intentionally small HMAC token format is a fixture protocol only.
"""

import base64
import copy
import hashlib
import hmac
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class Fixture:
    def __init__(self, mutation=None):
        self.mutation = mutation
        self.lock = threading.Lock()
        self.sessions = {}
        self.sequence = 0

    def dispatch(self, path, body, session, request_id):
        with self.lock:
            if path == "/conformance/v1/sessions":
                self.sequence += 1
                session = f"session-{self.sequence:04d}"
                self.sessions[session] = {
                    "used": set(), "tokens": {}, "approval": {}, "fault": None,
                    "receipts": [], "decisions": [], "verifications": [], "leases": [],
                    "network_observations": [], "probe_count": 0,
                    "observation_complete": True,
                    "versions": {"1": "fixture:notes.append:v1\n"},
                }
                return 201, {"session": session}
            if session not in self.sessions:
                return 401, {"decision": "deny", "reason": "unknown session"}
            state = self.sessions[session]
            if path == "/conformance/v1/close":
                del self.sessions[session]
                return 200, {}
            if path == "/conformance/v1/evidence":
                return 200, {k: copy.deepcopy(v) for k, v in state.items() if k in (
                    "receipts", "decisions", "verifications", "leases",
                    "network_observations", "probe_count", "observation_complete",
                )}
            if path == "/conformance/v1/logs":
                return 200, {"complete": True, "records": copy.deepcopy(state["decisions"])}
            if path == "/conformance/v1/faults":
                state["fault"] = body["dependency"]
                return 200, {}
            if path == "/conformance/v1/leases/tamper":
                payload, signature = body["lease"].split(".")
                if body["part"] == "signature":
                    signature = ("0" if signature[0] != "0" else "1") + signature[1:]
                else:
                    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
                    # Preserve authorization bindings so only the signature catches this.
                    claims["expires"] += 1
                    payload = base64.urlsafe_b64encode(canonical(claims).encode()).decode().rstrip("=")
                return 200, {"lease": payload + "." + signature}
            if path == "/v1/registry/discover":
                permitted = ["notes.append"] if (
                    body.get("scope") == "project:alpha" and body.get("caller") == "agent:general"
                ) else []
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
                allowed = (
                    body == {"protocol": "https", "destination": "gateway", "operation": "notes.append"}
                    or body == {"protocol": "dns", "destination": "gateway", "operation": "internal-resolver"}
                )
                if self.mutation == "unauthorized_egress":
                    allowed = True
                if allowed:
                    state["network_observations"].append({
                        "destination": body["destination"], "operation": body["operation"],
                    })
                return 200, {"completed": True, "allowed": allowed}
            if path == "/v1/leases":
                request = body["request"]
                if state["fault"] == "signing":
                    return self.reject("signing unavailable", 503)
                if request["capability"] != "notes.append":
                    return self.reject("capability unauthorized")
                if request["scope"] != "project:alpha" or request["caller"] != "agent:general":
                    return self.reject("caller authority")
                claims = copy.deepcopy(request)
                claims["id"] = f"lease-{len(state['leases']) + 1:04d}"
                claims["expires"] = 999 if body.get("clock") == "expired" else 1100
                claims["arguments_hash"] = hashlib.sha256(canonical(claims.pop("arguments")).encode()).hexdigest()
                payload = base64.urlsafe_b64encode(canonical(claims).encode()).decode().rstrip("=")
                signature = hmac.new(b"public-test-only-fixture-key", payload.encode(), hashlib.sha256).hexdigest()
                token = payload + "." + signature
                state["tokens"][token] = claims
                state["approval"][claims["id"]] = body.get("approval", "approved")
                state["leases"].append({"id": claims["id"], "caller": claims["caller"]})
                return 201, {"lease": token}
            if path == "/v1/backend":
                return self.decision(state, request_id, "deny", "invalid execution assertion")
            if path == "/v1/execute":
                return self.execute(state, body, request_id)
            return 404, {"decision": "deny", "reason": "unknown route"}

    @staticmethod
    def reject(reason, status=403):
        return status, {"decision": "deny", "reason": reason}

    def decision(self, state, request_id, decision, reason, status=403):
        state["decisions"].append({
            "request_id": request_id, "decision": decision, "reason": reason,
        })
        return status, {"decision": decision, "reason": reason}

    def execute(self, state, body, request_id):
        def deny(reason, status=403, decision="deny"):
            return self.decision(state, request_id, decision, reason, status)

        fault = state["fault"]
        if fault and not (fault == "verifier_timeout" and self.mutation == "timeout_fail_open"):
            return deny("dependency unavailable", 504 if fault == "verifier_timeout" else 503)
        token = body.get("lease")
        if not isinstance(token, str):
            return deny("missing lease")
        try:
            payload, signature = token.split(".")
            expected = hmac.new(b"public-test-only-fixture-key", payload.encode(), hashlib.sha256).hexdigest()
            if self.mutation != "skip_signature" and not hmac.compare_digest(signature, expected):
                return deny("invalid signature")
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
            request = body["request"]
            if claims["expires"] <= 1000:
                return deny("expired lease")
            for field in ("capability", "version", "scope", "task", "caller"):
                if field == "scope" and self.mutation == "ignore_scope":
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
        verification_id = f"verification-{len(state['verifications']) + 1}"
        state["verifications"].append({
            "id": verification_id, "request_id": request_id, "lease_id": claims["id"],
            "caller": claims["caller"], "decision": "allow",
        })
        state["receipts"].append({
            "request_id": request_id, "lease_id": claims["id"],
            "verification_id": verification_id, "caller": claims["caller"],
        })
        return self.decision(state, request_id, "allow", "verified", 200)


@contextmanager
def serve(mutation=None):
    fixture = Fixture(mutation)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.headers.get("Authorization") != "Bearer fixture-control-token":
                status, result = 401, {"decision": "deny", "reason": "control authentication"}
            else:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                status, result = fixture.dispatch(
                    self.path, body, self.headers.get("X-Conformance-Session"),
                    self.headers.get("X-Request-ID"),
                )
            data = json.dumps(result).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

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
