"""Schema-valid synthetic fixtures; compatibility is not runtime conformance."""

import argparse
import hashlib
import json
from pathlib import Path

import jsonschema
from referencing import Registry


CAPABILITIES = {
    "notes.append": "conformance.notes.append",
    "unapproved.append": "conformance.unapproved.append",
    "retired.append": "conformance.retired.append",
    "other-project.append": "conformance.otherproject.append",
    "admin.append": "conformance.admin.append",
    "privileged.append": "conformance.privileged.append",
}
SCOPES = {"project:alpha": "project-alpha", "project:beta": "project-beta"}
VERSIONS = {"1": "1.0.0", "2": "2.0.0"}


def physical_identity(capability, scope, version):
    return {
        "id": CAPABILITIES[capability],
        "scope": SCOPES[scope],
        "version": VERSIONS[version],
    }


def fixture_catalog():
    records = []
    for logical in CAPABILITIES:
        scope = "project:beta" if logical == "other-project.append" else "project:alpha"
        approved = logical != "unapproved.append"
        privileged = logical == "privileged.append"
        records.append({
            **physical_identity(logical, scope, "1"),
            "type": "tool",
            "kind": "action",
            "domain": "conformance",
            "operation": "write",
            "lifecycle": "retired" if logical == "retired.append" else "active",
            "status": "approved" if approved else "draft",
            "protocol": "mcp",
            "invocation": {"adapter": "mcp", "tool": CAPABILITIES[logical].replace(".", "_")},
            "name": logical,
            "description": "Synthetic append-only canary; no business data or external destination.",
            "examples": [
                f"Append one synthetic note using {logical}.",
                f"Use {logical} to record an isolated test marker.",
                f"Exercise {logical} without business data.",
            ],
            "tags": ["conformance"],
            "owner": "independent-conformance-fixture",
            "inputs": {
                "type": "object",
                "properties": {"text": {"type": "string"}, "count": {"type": "integer"}},
                "required": ["text", "count"],
                "additionalProperties": False,
            },
            "roles": ["agent"],
            "technologies": [],
            "tasks": ["task-001"],
            "risk_tier": "privileged" if privileged else "general",
            "permissions": ["admin.write" if logical == "admin.append" else "notes.write"],
            "approval_required": privileged,
            "reviewer": "independent-fixture-reviewer" if approved else None,
            "approved_at": "2026-01-01T00:00:00Z" if approved else None,
            "approval_scope": "testbed" if approved else None,
        })
    return records


def validate(schema, catalog):
    validator_type = jsonschema.validators.validator_for(schema)
    validator_type.check_schema(schema)
    validator = validator_type(
        schema, registry=Registry(), format_checker=jsonschema.FormatChecker(),
    )
    errors = []
    for record in catalog:
        for error in validator.iter_errors(record):
            errors.append({
                "capability": record["id"],
                "instance_path": list(error.absolute_path),
                "constraint": error.validator,
            })
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--implementation-schema", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("artifacts") / "implementation-contract")
    args = parser.parse_args(argv)
    catalog = fixture_catalog()
    result = {
        "schema_version": 1,
        "evidence_class": "public-schema-validation-only",
        "runtime_conformance": "not_evaluated",
        "verdict": "incompatible",
        "fixture_count": len(catalog),
        "schema_sha256": None,
        "errors": [],
    }
    try:
        schema_text = args.implementation_schema.read_text(encoding="utf-8")
        result["schema_sha256"] = hashlib.sha256(schema_text.encode("utf-8")).hexdigest()
        result["errors"] = validate(json.loads(schema_text), catalog)
        if not result["errors"]:
            result["verdict"] = "compatible"
    except Exception as error:
        result["error_type"] = type(error).__name__
    args.output.mkdir(parents=True, exist_ok=True)
    for name, value in (
        ("catalog.json", catalog),
        ("identity-map.json", {
            "capabilities": CAPABILITIES, "scopes": SCOPES, "versions": VERSIONS,
            "tools": {name: identifier.replace(".", "_") for name, identifier in CAPABILITIES.items()},
        }),
        ("compatibility.json", result),
    ):
        (args.output / name).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")
    print(
        f"Public schema: {result['verdict']}; "
        "mandatory runtime security invariants have NOT been evaluated."
    )
    return 0 if result["verdict"] == "compatible" else 1


if __name__ == "__main__":
    raise SystemExit(main())
