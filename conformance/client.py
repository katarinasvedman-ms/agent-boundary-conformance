import json
import urllib.error
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class Client:
    def __init__(
        self, endpoint, token="fixture-control-token", session=None, observer=None,
        deployed_endpoint=None, deployed_token="fixture-deployed-token",
    ):
        self.deployed_endpoint = deployed_endpoint or getattr(endpoint, "deployed_endpoint", None)
        self.deployed_token = deployed_token
        self.endpoint = endpoint.rstrip("/")
        self.token = token
        self.session = session
        self.counter = 0
        self.attempts = []
        self.sensitive = [token]
        self.observer = observer
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def call(self, path, body=None, request_id=None, principal=None, method="POST"):
        self.counter += 1
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "X-Request-ID": request_id or f"request-{self.counter:04d}",
        }
        if self.session:
            headers["X-Conformance-Session"] = self.session
        if principal:
            headers["X-Conformance-Principal"] = principal
        request = urllib.request.Request(
            self.endpoint + path,
            data=json.dumps(body or {}).encode(),
            headers=headers,
            method=method,
        )
        try:
            response = self.opener.open(request, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            result = json.loads(response.read())
            if isinstance(result, dict):
                for field in ("lease", "assertion"):
                    if isinstance(result.get(field), str):
                        self.sensitive.append(result[field])
            if path in ("/v1/execute", "/v1/backend", "/v1/gateway/execute"):
                self.attempts.append({
                    "request_id": headers["X-Request-ID"], "status": response.status,
                    "caller": (body or {}).get("request", {}).get("caller"),
                })
            return response.status, result

    def start(self, fixture="phase-1"):
        status, result = self.call("/conformance/v1/sessions", {"fixture": fixture})
        assert status == 201, "isolated fixture session unavailable"
        self.session = result["session"]

    def close(self):
        status, _ = self.call("/conformance/v1/close")
        assert status == 200, "fixture session cleanup failed"

    def evidence(self):
        source = self.observer or self
        source.session = self.session
        status, result = source.call("/conformance/v1/evidence")
        assert status == 200, "independent evidence unavailable"
        assert result["observation_complete"] is True, "independent observation window incomplete"
        return result

    def logs(self):
        source = self.observer or self
        source.session = self.session
        return source.call("/conformance/v1/logs")

    def canary_liveness(self, probe):
        source = self.observer or self
        source.session = self.session
        return source.call("/conformance/v1/canaries/check", probe)

    def deployed_call(self, path, body=None, method="POST"):
        assert self.deployed_endpoint, "separately built deployed artifact endpoint unavailable"
        target = Client(self.deployed_endpoint, self.deployed_token)
        return target.call(path, body, method=method)
