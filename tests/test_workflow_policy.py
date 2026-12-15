import copy
import json
import re
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]


def read_workflow(name):
    return yaml.load(
        (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )


def enforce_policy(workflow):
    triggers = workflow["on"]
    assert isinstance(triggers, dict)
    assert "pull_request_target" not in triggers and "workflow_run" not in triggers
    assert workflow["permissions"] == {"contents": "read"}
    expressions = re.findall(r"\$\{\{(.*?)\}\}", json.dumps(workflow), flags=re.DOTALL)
    privileged = any(re.search(r"\bsecrets\b", value, re.IGNORECASE) for value in expressions) or any(
        "environment" in job for job in workflow["jobs"].values()
    )
    if privileged:
        assert set(triggers) <= {"workflow_dispatch", "schedule"}
        inputs = triggers["workflow_dispatch"]["inputs"]
        assert inputs["target_sha"]["required"] == "true"
        assert inputs["target_sha"]["type"] == "string" and "default" not in inputs["target_sha"]
    for job in workflow["jobs"].values():
        assert job["permissions"] == {"contents": "read"}
        if privileged:
            assert job.get("environment") == "security-conformance"
            for guard in ("github.event_name", "github.repository", "github.ref", "refs/heads/main"):
                assert guard in job.get("if", "")
        else:
            assert "environment" not in job
        for step in job["steps"]:
            if "uses" in step:
                assert re.fullmatch(r"[A-Za-z0-9_./-]+@[0-9a-f]{40}", step["uses"])
                if step["uses"].startswith("actions/checkout@"):
                    assert step["with"]["persist-credentials"] == "false"
                    assert step["with"]["ref"] == "${{ github.sha }}"
            assert "${{" not in step.get("run", "")


@pytest.mark.parametrize("name", ["conformance.yml", "integration.yml"])
def test_public_workflows_enforce_unprivileged_pr_and_pinned_actions(name):
    enforce_policy(read_workflow(name))


@pytest.mark.parametrize("fault", [
    "mutable-action", "pull-request-target", "fork-secrets", "write-permissions",
    "missing-environment", "missing-main-guard", "shell-input-interpolation",
])
def test_workflow_policy_rejects_privilege_regressions(fault):
    workflow = copy.deepcopy(read_workflow("integration.yml"))
    job = workflow["jobs"]["integration"]
    if fault == "mutable-action":
        next(step for step in job["steps"] if "uses" in step)["uses"] = "actions/checkout@main"
    elif fault == "pull-request-target":
        workflow["on"]["pull_request_target"] = ""
    elif fault == "fork-secrets":
        workflow["on"]["pull_request"] = ""
    elif fault == "write-permissions":
        job["permissions"]["contents"] = "write"
    elif fault == "missing-environment":
        job.pop("environment")
    elif fault == "missing-main-guard":
        job["if"] = "true"
    else:
        job["steps"][0]["run"] = "echo '${{ inputs.target_sha }}'"
    with pytest.raises(AssertionError):
        enforce_policy(workflow)


@pytest.mark.parametrize("expression", [
    "${{ secrets['X'] }}", "${{ toJSON(secrets) }}", "${{ sEcReTs.X }}",
])
def test_pr_workflow_rejects_all_secret_expression_syntax(expression):
    workflow = read_workflow("conformance.yml")
    workflow["jobs"]["foundation"]["env"] = {"TOKEN": expression}
    with pytest.raises(AssertionError):
        enforce_policy(workflow)


@pytest.mark.parametrize("expression", [
    "${{ github.event.pull_request.title }}", "${{ github.sha }}", "${{ inputs.target_sha }}",
])
def test_run_scripts_reject_all_expression_interpolation(expression):
    workflow = read_workflow("conformance.yml")
    workflow["jobs"]["foundation"]["steps"].append({"run": f"echo '{expression}'"})
    with pytest.raises(AssertionError):
        enforce_policy(workflow)
