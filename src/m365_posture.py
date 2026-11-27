#!/usr/bin/env python3
"""Deterministic, offline posture checks for a sanitized M365 snapshot."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    resource: str
    title: str
    recommendation: str


class SnapshotError(ValueError):
    """Raised when the input is incomplete or unsafe to interpret."""


def _require_list(snapshot: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = snapshot.get(key)
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise SnapshotError(f"'{key}' must be a list of objects")
    return value


def _require_controls(snapshot: dict[str, Any]) -> dict[str, Any]:
    controls = snapshot.get("controls")
    if not isinstance(controls, dict):
        raise SnapshotError("'controls' must be an object")
    required = {
        "expected_emergency_accounts": int,
        "maximum_signature_age_days": int,
        "maximum_privileged_sign_in_age_days": int,
    }
    for key, expected_type in required.items():
        value = controls.get(key)
        if not isinstance(value, expected_type) or isinstance(value, bool) or value < 0:
            raise SnapshotError(f"controls.{key} must be a non-negative integer")
    return controls


def _identity_findings(
    users: Iterable[dict[str, Any]], controls: dict[str, Any]
) -> list[Finding]:
    findings: list[Finding] = []
    emergency_accounts = 0
    for user in users:
        resource = str(user.get("id", "unknown-user"))
        enabled = bool(user.get("account_enabled", False))
        privileged = bool(user.get("privileged", False))
        emergency = bool(user.get("emergency_access", False))
        mfa_registered = bool(user.get("mfa_registered", False))
        sign_in_age = user.get("last_sign_in_days_ago")

        if enabled and emergency:
            emergency_accounts += 1
        if enabled and privileged and not emergency and not mfa_registered:
            findings.append(
                Finding(
                    "IDENTITY-001",
                    "critical",
                    resource,
                    "Enabled privileged identity has no registered MFA method",
                    "Register a strong authentication method and verify policy enforcement.",
                )
            )
        if enabled and not privileged and not mfa_registered:
            findings.append(
                Finding(
                    "IDENTITY-002",
                    "medium",
                    resource,
                    "Enabled user has no registered MFA method",
                    "Complete registration and confirm the applicable access policy.",
                )
            )
        if (
            enabled
            and privileged
            and isinstance(sign_in_age, int)
            and sign_in_age > controls["maximum_privileged_sign_in_age_days"]
        ):
            findings.append(
                Finding(
                    "IDENTITY-003",
                    "medium",
                    resource,
                    "Privileged identity has not signed in within the review window",
                    "Validate ownership and continued need before disabling or removing access.",
                )
            )

    expected = controls["expected_emergency_accounts"]
    if emergency_accounts != expected:
        findings.append(
            Finding(
                "IDENTITY-004",
                "high",
                "tenant-policy",
                f"Emergency access account count is {emergency_accounts}; policy expects {expected}",
                "Review the emergency access design and perform a documented access test.",
            )
        )
    return findings


def _endpoint_findings(
    devices: Iterable[dict[str, Any]], controls: dict[str, Any]
) -> list[Finding]:
    findings: list[Finding] = []
    for device in devices:
        resource = str(device.get("id", "unknown-device"))
        managed = bool(device.get("managed", False))
        compliant = bool(device.get("compliant", False))
        onboarded = bool(device.get("defender_onboarded", False))
        signature_age = device.get("signature_age_days")

        if not managed:
            findings.append(
                Finding(
                    "ENDPOINT-001",
                    "high",
                    resource,
                    "Device is not managed",
                    "Confirm ownership and enroll or exclude it through an approved process.",
                )
            )
        elif not compliant:
            findings.append(
                Finding(
                    "ENDPOINT-002",
                    "high",
                    resource,
                    "Managed device is not compliant",
                    "Review failed compliance controls and remediate through the device workflow.",
                )
            )
        if not onboarded:
            findings.append(
                Finding(
                    "DEFENDER-001",
                    "critical",
                    resource,
                    "Device is not onboarded to endpoint protection",
                    "Validate platform eligibility and complete the approved onboarding workflow.",
                )
            )
        elif isinstance(signature_age, int) and signature_age > controls["maximum_signature_age_days"]:
            findings.append(
                Finding(
                    "DEFENDER-002",
                    "medium",
                    resource,
                    "Endpoint protection signatures are older than policy",
                    "Investigate update health, connectivity, and platform reporting latency.",
                )
            )
    return findings


def analyze_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Validate and analyze one sanitized snapshot."""
    if snapshot.get("schema_version") != 1:
        raise SnapshotError("schema_version must be 1")
    if not isinstance(snapshot.get("as_of"), str) or not snapshot["as_of"]:
        raise SnapshotError("'as_of' must be a non-empty string")
    users = _require_list(snapshot, "users")
    devices = _require_list(snapshot, "devices")
    controls = _require_controls(snapshot)

    findings = _identity_findings(users, controls) + _endpoint_findings(devices, controls)
    findings.sort(key=lambda item: (SEVERITY_ORDER[item.severity], item.rule_id, item.resource))
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] += 1

    return {
        "schema_version": 1,
        "as_of": snapshot["as_of"],
        "summary": {
            "users_reviewed": len(users),
            "devices_reviewed": len(devices),
            "findings": len(findings),
            "by_severity": counts,
        },
        "findings": [asdict(finding) for finding in findings],
    }


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# M365 posture review",
        "",
        f"Snapshot date: **{report['as_of']}**",
        "",
        f"Reviewed {summary['users_reviewed']} identities and {summary['devices_reviewed']} devices; "
        f"identified {summary['findings']} findings.",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    for severity in ("critical", "high", "medium", "low"):
        lines.append(f"| {severity.title()} | {summary['by_severity'][severity]} |")
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No findings for the supplied policy snapshot.")
    for finding in report["findings"]:
        lines.extend(
            [
                f"### {finding['rule_id']} · {finding['severity'].upper()}",
                "",
                f"**Resource:** `{finding['resource']}`  ",
                f"**Observation:** {finding['title']}  ",
                f"**Next step:** {finding['recommendation']}",
                "",
            ]
        )
    lines.extend(
        [
            "## Interpretation boundary",
            "",
            "This deterministic report is a review aid, not proof of compliance or a substitute for authorization and human validation.",
            "",
        ]
    )
    return "\n".join(lines)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path, help="Sanitized JSON snapshot")
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown")
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    try:
        snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"))
        if not isinstance(snapshot, dict):
            raise SnapshotError("snapshot root must be an object")
        report = analyze_snapshot(snapshot)
    except (OSError, json.JSONDecodeError, SnapshotError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
