import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conformance.client import Client
from conformance.runner import integration_config, main, write_report


def test_control_redirects_do_not_forward_credentials():
    forwarded = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(302)
            self.send_header("Location", "/credential-capture")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def do_GET(self):
            forwarded.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        client = Client(f"http://127.0.0.1:{server.server_port}")
        assert client.call("/redirect")[0] == 302
        assert forwarded == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("fault", ["http", "same-observer", "bad-sha", "missing-token", "wrong-identity"])
def test_live_configuration_rejects_untrusted_target(monkeypatch, fault):
    settings = {
        "AB_LIVE_SECURITY_TESTS": "I_ACKNOWLEDGE_ISOLATED_TEST_TARGET",
        "AB_ENDPOINT": "https://target.example",
        "AB_CONTROL_TOKEN": "synthetic-control",
        "AB_OBSERVER_ENDPOINT": "https://observer.example",
        "AB_OBSERVER_TOKEN": "synthetic-observer",
        "AB_DEPLOYMENT_SHA": "a" * 40,
    }
    if fault == "http":
        settings["AB_ENDPOINT"] = "http://target.example"
    elif fault == "same-observer":
        settings["AB_OBSERVER_ENDPOINT"] = settings["AB_ENDPOINT"]
    elif fault == "bad-sha":
        settings["AB_DEPLOYMENT_SHA"] = "main"
    elif fault == "missing-token":
        settings["AB_CONTROL_TOKEN"] = ""
    for key, value in settings.items():
        monkeypatch.setenv(key, value)
    if fault == "wrong-identity":
        monkeypatch.setattr(Client, "call", lambda *_: (200, {
            "deployment_sha": "b" * 40, "target_origin": settings["AB_ENDPOINT"],
            "observation_ready": True, "mode": "deployed",
        }))
    with pytest.raises(ValueError):
        integration_config()


def test_incomplete_passing_results_cannot_pass(tmp_path):
    result = [{"invariant": "AB-LEASE-001", "case": "missing_lease", "status": "pass"}]
    assert write_report(tmp_path, "integration", result, []) == 1
    assert json.loads((tmp_path / "result.json").read_text())["coverage_complete"] is False


def test_invalid_schema_still_produces_failure_report(tmp_path, monkeypatch):
    import conformance.runner as runner

    def broken():
        raise ValueError("synthetic-secret-must-not-be-logged")

    monkeypatch.setattr(runner, "load_spec", broken)
    assert main(["--output", str(tmp_path)]) == 1
    report = (tmp_path / "result.json").read_text()
    assert "synthetic-secret-must-not-be-logged" not in report
    assert json.loads(report)["verdict"] == "fail"


def test_requirements_fingerprint_is_platform_independent(tmp_path, monkeypatch):
    import conformance.runner as runner

    monkeypatch.setattr(runner, "ROOT", tmp_path)
    spec = tmp_path / "spec"
    spec.mkdir()
    path = spec / "security-invariants.yaml"
    path.write_bytes(b"fixture:\r\n  value: 1\r\n")
    windows_digest = runner.requirements_digest()
    path.write_bytes(b"fixture:\n  value: 1\n")
    assert runner.requirements_digest() == windows_digest
