#!/usr/bin/env python3
"""Validate checked-in example reports against stable local contracts."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

from jsonschema import Draft4Validator, Draft202012Validator, FormatChecker, ValidationError
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "configs" / "schemas"
REPORTS = ROOT / "examples" / "reports"
SARIF_SCHEMA = ROOT / "tools" / "vendor" / "oasis-sarif-2.1.0-errata01" / "sarif-schema-2.1.0.json"
SARIF_SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def load_sarif_validator() -> Draft4Validator:
    """Load the pinned OASIS schema with no remote reference retrieval."""
    source = SARIF_SCHEMA.read_bytes()
    if sha256(source).hexdigest() != SARIF_SCHEMA_SHA256:
        raise ValueError(f"SARIF schema digest mismatch: {SARIF_SCHEMA}")
    schema = json.loads(source)
    Draft4Validator.check_schema(schema)
    return Draft4Validator(schema, registry=Registry(), format_checker=FormatChecker())


def main() -> int:
    report_schema = json.loads((SCHEMAS / "report.schema.json").read_text(encoding="utf-8"))
    finding_schema = json.loads((SCHEMAS / "finding.schema.json").read_text(encoding="utf-8"))
    finding_resource = Resource.from_contents(finding_schema)
    registry = (
        Registry()
        .with_resource("finding.schema.json", finding_resource)
        .with_resource(finding_schema["$id"], finding_resource)
    )
    validator = Draft202012Validator(
        report_schema,
        registry=registry,
        format_checker=FormatChecker(),
    )
    report_count = 0
    sarif_validator = load_sarif_validator()
    sarif_count = 0
    for path in sorted(REPORTS.rglob("*")):
        if not path.is_file() or path.suffix not in {".json", ".sarif"}:
            continue
        payload = json.loads(path.read_text(encoding="utf-8"))
        if path.suffix == ".sarif":
            try:
                sarif_validator.validate(payload)
            except ValidationError as error:
                raise ValueError(
                    f"{path.relative_to(ROOT)} {error.json_path}: {error.message}"
                ) from None
            if not isinstance(payload.get("runs"), list):
                raise ValueError(f"Expected a list of SARIF runs: {path}")
            sarif_count += 1
        else:
            validator.validate(payload)
            report_count += 1
    print(f"Validated {report_count} toolkit reports and {sarif_count} SARIF reports")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
