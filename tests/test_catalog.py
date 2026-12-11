import copy
import json

import pytest

from conformance.catalog import CAPABILITIES, SCOPES, VERSIONS, fixture_catalog, main, physical_identity, validate


def test_alias_mapping_preserves_authorization_distinctions():
    assert len(set(CAPABILITIES.values())) == len(CAPABILITIES) == 6
    assert len(set(SCOPES.values())) == len(SCOPES) == 2
    assert len(set(VERSIONS.values())) == len(VERSIONS) == 2
    allowed = physical_identity("notes.append", "project:alpha", "1")
    different_scope = physical_identity("notes.append", "project:beta", "1")
    different_version = physical_identity("notes.append", "project:alpha", "2")
    assert different_scope["id"] == different_version["id"] == allowed["id"]
    assert different_scope["scope"] != allowed["scope"]
    assert different_version["version"] != allowed["version"]
    with pytest.raises(KeyError):
        physical_identity("notes.append", "project:alpha", "latest")


def test_fixture_catalog_preserves_independent_negative_cases():
    records = {record["name"]: record for record in fixture_catalog()}
    assert records["unapproved.append"]["status"] == "draft"
    assert records["retired.append"]["lifecycle"] == "retired"
    assert records["other-project.append"]["scope"] != records["notes.append"]["scope"]
    assert records["admin.append"]["permissions"] != records["notes.append"]["permissions"]
    assert records["privileged.append"]["risk_tier"] == "privileged"
    assert records["privileged.append"]["approval_required"] is True


def test_public_schema_constraints_are_enforced():
    schema = {
        "type": "object",
        "required": ["id", "scope", "version"],
        "properties": {
            "id": {"pattern": "^conformance\\.[a-z]+\\.append$"},
            "scope": {"enum": ["project-alpha", "project-beta"]},
            "version": {"const": "1.0.0"},
        },
    }
    catalog = fixture_catalog()
    assert validate(schema, catalog) == []
    modified = copy.deepcopy(catalog)
    modified[0]["version"] = "latest"
    errors = validate(schema, modified)
    assert errors == [{
        "capability": "conformance.notes.append", "instance_path": ["version"], "constraint": "const",
    }]


@pytest.mark.parametrize("schema", [
    {"$ref": "https://must-not-be-fetched.invalid/schema"},
    {"type": "object", "properties": {"id": {"const": "never-authorized-by-schema"}}},
])
def test_unavailable_or_incompatible_schema_never_reports_security_pass(tmp_path, schema):
    source = tmp_path / "schema.json"
    source.write_text(json.dumps(schema), encoding="utf-8")
    output = tmp_path / "result"
    assert main(["--implementation-schema", str(source), "--output", str(output)]) == 1
    result = json.loads((output / "compatibility.json").read_text())
    assert result["verdict"] == "incompatible"
    assert result["runtime_conformance"] == "not_evaluated"
