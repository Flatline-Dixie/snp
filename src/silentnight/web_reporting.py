"""Masked website-scan report output."""

import csv
import json
from pathlib import Path
import sys
from typing import TextIO

from .web_models import WebDisclosure, WebFinding, WebScanResult


_FIELDS = [
    "record_type",
    "resource_url",
    "line",
    "finding_type",
    "severity",
    "confidence",
    "masked_evidence",
    "remediation",
    "observation",
    "disclosure_type",
    "disclosure_value",
    "scan_time",
    "scope",
    "selected_scheme",
]


def write_web_report(
    result: WebScanResult,
    output_format: str,
    *,
    stream: TextIO | None = None,
) -> None:
    """Write masked findings, observations, disclosures, and safe metadata."""
    output_stream = stream
    if output_stream is None:
        default_stream = sys.stdout
        if default_stream is None:
            raise RuntimeError("standard output is unavailable")
        output_stream = default_stream
    if output_format == "json":
        json.dump(
            {
                "findings": [_finding_dict(finding) for finding in result.findings],
                "observations": [_finding_dict(finding) for finding in result.observations],
                "disclosures": [_disclosure_dict(item) for item in result.disclosures],
                "resources": [
                    {"url": resource.url, "kind": resource.kind}
                    for resource in result.resources
                ],
                "errors": result.errors,
                "scan_time": result.scan_time,
                "scope": result.scope,
                "selected_scheme": result.selected_scheme or None,
            },
            output_stream,
            indent=2,
        )
        output_stream.write("\n")
    elif output_format == "csv":
        writer = csv.DictWriter(output_stream, fieldnames=_FIELDS)
        writer.writeheader()
        writer.writerow(_csv_metadata(result))
        writer.writerows(
            _csv_finding(finding)
            for finding in _ordered_findings(result)
        )
        writer.writerows(_csv_disclosure(item) for item in result.disclosures)
    else:
        output_stream.write(f"Scan time (UTC): {result.scan_time}\n")
        output_stream.write(
            f"Authorized scope: {json.dumps(result.scope, sort_keys=True)}\n"
        )
        if result.selected_scheme:
            output_stream.write(f"Protocol used: {result.selected_scheme.upper()}\n")
        findings = _ordered_findings(result)
        if not findings and not result.disclosures:
            output_stream.write("No findings detected.\n")
        for finding in findings:
            label = "Observation: " if finding.observation else ""
            action_label = "Manual check:" if result.audit else "Remediation:"
            action = (
                f"Manually verify the source and value. {finding.remediation}"
                if result.audit
                else finding.remediation
            )
            output_stream.write(
                f"{finding.resource_url}#L{finding.line}: {label}{finding.finding_type} "
                f"(severity {finding.severity}; confidence {finding.confidence:.2f}) "
                f"{finding.masked_evidence}\n"
                f"  {action_label} {action}\n"
            )
        for item in result.disclosures:
            output_stream.write(
                f"{item.resource_url}#L{item.line}: {item.disclosure_type}: {item.value}\n"
            )
        output_stream.write(
            f"\n{len(result.findings)} finding(s); {len(result.observations)} observation(s); "
            f"{len(result.disclosures)} disclosure(s); {len(result.resources)} resource(s); "
            f"{len(result.errors)} retrieval error(s).\n"
        )


def write_web_report_file(result: WebScanResult, output_format: str, path: Path) -> None:
    """Write a web report to a file without including fetched source text."""
    with path.open("w", encoding="utf-8", newline="") as stream:
        write_web_report(result, output_format, stream=stream)


def _finding_dict(finding: WebFinding) -> dict[str, object]:
    return {
        "record_type": "observation" if finding.observation else "finding",
        "resource_url": finding.resource_url,
        "line": finding.line,
        "finding_type": finding.finding_type,
        "severity": finding.severity,
        "confidence": round(finding.confidence, 2),
        "masked_evidence": finding.masked_evidence,
        "remediation": finding.remediation,
        "observation": finding.observation,
    }


def _disclosure_dict(item: WebDisclosure) -> dict[str, object]:
    return {
        "resource_url": item.resource_url,
        "line": item.line,
        "disclosure_type": item.disclosure_type,
        "value": item.value,
    }


def _csv_finding(finding: WebFinding) -> dict[str, object]:
    return {
        **_finding_dict(finding),
        "disclosure_type": "",
        "disclosure_value": "",
        "scan_time": "",
        "scope": "",
        "selected_scheme": "",
    }


def _csv_disclosure(item: WebDisclosure) -> dict[str, object]:
    return {
        "record_type": "disclosure",
        "resource_url": item.resource_url,
        "line": item.line,
        "finding_type": "",
        "severity": "",
        "confidence": "",
        "masked_evidence": "",
        "remediation": "",
        "observation": "",
        "disclosure_type": item.disclosure_type,
        "disclosure_value": item.value,
        "scan_time": "",
        "scope": "",
        "selected_scheme": "",
    }


def _csv_metadata(result: WebScanResult) -> dict[str, object]:
    return {
        "record_type": "metadata",
        "resource_url": "",
        "line": "",
        "finding_type": "",
        "severity": "",
        "confidence": "",
        "masked_evidence": "",
        "remediation": "",
        "observation": "",
        "disclosure_type": "",
        "disclosure_value": "",
        "scan_time": result.scan_time,
        "scope": json.dumps(result.scope, sort_keys=True),
        "selected_scheme": result.selected_scheme,
    }


def _ordered_findings(result: WebScanResult) -> list[WebFinding]:
    findings = [*result.findings, *result.observations]
    if not result.audit:
        return findings
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(
        findings,
        key=lambda item: (
            severity_order.get(item.severity, 4),
            item.resource_url,
            item.line,
        ),
    )
