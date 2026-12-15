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


@pytest.fixture
def integration_settings(monkeypatch):
    settings = {
        "AB_LIVE_SECURITY_TESTS": "I_ACKNOWLEDGE_ISOLATED_TEST_TARGET",
        "AB_ENDPOINT": "https://target.example",
        "AB_CONTROL_TOKEN": "synthetic-control",
        "AB_OBSERVER_ENDPOINT": "https://observer.example",
        "AB_OBSERVER_TOKEN": "synthetic-observer",
        "AB_DEPLOYMENT_SHA": "a" * 40,
        "AB_CONFORMANCE_SHA": "c" * 40,
        "AB_DEPLOYED_ENDPOINT": "https://deployed.example",
        "AB_DEPLOYED_TOKEN": "synthetic-deployed",
    }
    for key, value in settings.items():
        monkeypatch.setenv(key, value)
    identity = {
        "implementation_repository": "katarinasvedman-ms/capability-registry",
        "deployment_sha": settings["AB_DEPLOYMENT_SHA"], "pushed_commit": True,
        "target_origin": settings["AB_ENDPOINT"],
        "deployed_origin": settings["AB_DEPLOYED_ENDPOINT"],
        "test_artifact_profile": "test", "deployed_artifact_profile": "deployed",
        "test_controls_linked": False, "observation_ready": True, "mode": "two-build-integration",
        "artifact_provenance_verified": True,
        "test_artifact_sha256": "1" * 64, "deployed_artifact_sha256": "2" * 64,
    }
    monkeypatch.setattr(Client, "call", lambda *_: (200, identity))
    return settings, identity


@pytest.mark.parametrize("fault", [
    "http", "same-observer", "bad-sha", "missing-token", "wrong-identity",
    "working-tree", "wrong-repository", "same-build-origin", "linked-controls",
    "wrong-test-profile", "wrong-deployed-profile", "bad-suite-sha", "wrong-deployed-origin",
    "same-artifact", "unverified-provenance",
])
def test_live_configuration_rejects_untrusted_target(monkeypatch, fault, integration_settings):
    settings, identity = integration_settings
    if fault == "http":
        monkeypatch.setenv("AB_ENDPOINT", "http://target.example")
    elif fault == "same-observer":
        monkeypatch.setenv("AB_OBSERVER_ENDPOINT", settings["AB_ENDPOINT"])
    elif fault == "bad-sha":
        monkeypatch.setenv("AB_DEPLOYMENT_SHA", "main")
    elif fault == "missing-token":
        monkeypatch.setenv("AB_CONTROL_TOKEN", "")
    elif fault == "wrong-identity":
        identity["deployment_sha"] = "b" * 40
    elif fault == "working-tree":
        identity["pushed_commit"] = False
    elif fault == "wrong-repository":
        identity["implementation_repository"] = "untrusted/implementation"
    elif fault == "same-build-origin":
        monkeypatch.setenv("AB_DEPLOYED_ENDPOINT", settings["AB_ENDPOINT"])
    elif fault == "linked-controls":
        identity["test_controls_linked"] = True
    elif fault == "wrong-test-profile":
        identity["test_artifact_profile"] = "deployed"
    elif fault == "wrong-deployed-profile":
        identity["deployed_artifact_profile"] = "test"
    elif fault == "bad-suite-sha":
        monkeypatch.setenv("AB_CONFORMANCE_SHA", "main")
    elif fault == "wrong-deployed-origin":
        identity["deployed_origin"] = "https://other.example"
    elif fault == "same-artifact":
        identity["deployed_artifact_sha256"] = identity["test_artifact_sha256"]
    elif fault == "unverified-provenance":
        identity["artifact_provenance_verified"] = False
    with pytest.raises(ValueError):
        integration_config()


def test_integration_accepts_matching_two_build_provenance(integration_settings):
    settings, _ = integration_settings
    assert integration_config().endpoint == settings["AB_OBSERVER_ENDPOINT"]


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
