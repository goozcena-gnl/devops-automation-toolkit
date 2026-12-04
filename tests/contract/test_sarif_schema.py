"""Contract tests for the OASIS SARIF 2.1.0 Errata 01 schema."""

from __future__ import annotations

import json
import runpy
from pathlib import Path

import pytest
from jsonschema import Draft4Validator, ValidationError

from devops_toolkit.core.models import Confidence, Evidence, Finding, Report, Severity
from devops_toolkit.reporters.sarif import render_sarif
from devops_toolkit.sample import build_sample_report

pytestmark = pytest.mark.contract
ROOT = Path(__file__).resolve().parents[2]
URI = "fixtures/caf%C3%A9%20name%23workflow.yml?mode=read#fixture"


@pytest.fixture(scope="module")
def sarif_validator() -> Draft4Validator:
    tools = runpy.run_path(str(ROOT / "tools" / "validate_reports.py"))
    return tools["load_sarif_validator"]()


def _with_evidence(location: str | None, line: int | None = None) -> Report:
    report = build_sample_report()
    report.findings[0].evidence = Evidence(
        summary="Synthetic fixture", location=location, line=line
    )
    return report


def test_sarif_location_without_line() -> None:
    report = _with_evidence(URI)
    result = json.loads(render_sarif(report))["runs"][0]["results"][0]
    assert result["locations"] == [{"physicalLocation": {"artifactLocation": {"uri": URI}}}]


def test_sarif_location_with_line(sarif_validator: Draft4Validator) -> None:
    payload = json.loads(render_sarif(_with_evidence(URI, 12)))
    sarif_validator.validate(payload)
    location = payload["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location == {"artifactLocation": {"uri": URI}, "region": {"startLine": 12}}


def test_sarif_without_location(sarif_validator: Draft4Validator) -> None:
    payload = json.loads(render_sarif(_with_evidence(None, 12)))
    sarif_validator.validate(payload)
    assert "locations" not in payload["runs"][0]["results"][0]


def test_sarif_empty_report(sarif_validator: Draft4Validator) -> None:
    report = build_sample_report()
    report.findings = []
    payload = json.loads(render_sarif(report))
    sarif_validator.validate(payload)
    assert payload["runs"][0]["results"] == []
    assert payload["runs"][0]["tool"]["driver"]["rules"] == []


def test_sarif_keeps_order_and_finding_contract(sarif_validator: Draft4Validator) -> None:
    report = _with_evidence(URI)
    first = report.findings[0]
    second = Finding(
        id="SARIF-CONTRACT-SECOND",
        tool=first.tool,
        category=first.category,
        severity=Severity.HIGH,
        confidence=Confidence.LOW,
        title="Synthetic suppressed résumé",
        recommendation="Review the referenced fixture.",
        evidence=Evidence(
            summary="Synthetic fixture", location="file:///tmp/%E6%A4%9C%E8%A8%BC.yml"
        ),
        suppressed=True,
    )
    report.findings.append(second)
    report.findings.append(first)
    fingerprints = [finding.fingerprint for finding in report.findings]
    output = render_sarif(report)
    payload = json.loads(output)
    sarif_validator.validate(payload)
    assert output == render_sarif(report)

    run = payload["runs"][0]
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == [first.id, second.id]
    assert [result["ruleId"] for result in run["results"]] == [first.id, second.id, first.id]
    assert [
        result["partialFingerprints"]["primaryLocationLineHash"] for result in run["results"]
    ] == fingerprints
    assert [finding.fingerprint for finding in report.findings] == fingerprints
    suppressed = run["results"][1]
    assert suppressed["level"] == "error"
    assert suppressed["message"] == {"text": second.title}
    assert suppressed["properties"] == {
        "category": second.category,
        "confidence": "low",
        "suppressed": True,
        "recommendation": second.recommendation,
    }


def test_sarif_example_reports_against_oasis_schema(sarif_validator: Draft4Validator) -> None:
    examples = sorted((ROOT / "examples" / "reports").rglob("*.sarif"))
    assert examples
    for example in examples:
        sarif_validator.validate(json.loads(example.read_bytes()))


def test_sarif_rejects_empty_region(sarif_validator: Draft4Validator) -> None:
    payload = json.loads(render_sarif(_with_evidence(URI)))
    location = payload["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    location["region"] = {}
    with pytest.raises(ValidationError) as error:
        sarif_validator.validate(payload)
    assert error.value.json_path.endswith(".physicalLocation.region")


def test_sarif_rejects_invalid_result_level(sarif_validator: Draft4Validator) -> None:
    payload = json.loads(render_sarif(_with_evidence(URI)))
    payload["runs"][0]["results"][0]["level"] = "critical"
    with pytest.raises(ValidationError) as error:
        sarif_validator.validate(payload)
    assert error.value.json_path == "$.runs[0].results[0].level"
