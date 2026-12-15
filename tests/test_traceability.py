import re
from pathlib import Path

from conformance.runner import load_spec


def test_every_handoff_statement_and_executable_case_is_traced():
    text = (Path(__file__).resolve().parents[1] / "docs" / "traceability.md").read_text(encoding="utf-8")
    expected_rows = {
        *(f"H-LEASE-{n:02d}" for n in range(1, 7)),
        *(f"H-SANDBOX-{n:02d}" for n in range(1, 8)),
        *(f"H-REGISTRY-{n:02d}" for n in range(1, 7)),
        *(f"H-GATEWAY-{n:02d}" for n in range(1, 6)),
        *(f"H-AUDIT-{n:02d}" for n in range(1, 5)),
    }
    owners = {case: item["id"] for item in load_spec() for case in item["cases"]}
    identifiers = set(owners.values())
    seen_rows, seen_cases, seen_invariants = set(), set(), set()
    for line in text.splitlines():
        if not line.startswith("| H-"):
            continue
        columns = [column.strip() for column in line.split("|")[1:-1]]
        row, _, invariant_column, case_column = columns
        assert row not in seen_rows
        seen_rows.add(row)
        invariants = set(re.findall(r"`([^`]+)`", invariant_column))
        cases = set(re.findall(r"`([^`]+)`", case_column))
        assert invariants and cases
        assert invariants <= identifiers and cases <= owners.keys()
        assert all(owners[case] in invariants for case in cases)
        seen_invariants |= invariants
        seen_cases |= cases
    assert seen_rows == expected_rows
    assert seen_cases == owners.keys()
    assert seen_invariants == identifiers
