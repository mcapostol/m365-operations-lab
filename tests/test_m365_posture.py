import json
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from m365_posture import SnapshotError, analyze_snapshot, render_markdown


def baseline():
    return {
        "schema_version": 1,
        "as_of": "2026-11-01",
        "controls": {
            "expected_emergency_accounts": 2,
            "maximum_signature_age_days": 2,
            "maximum_privileged_sign_in_age_days": 45,
        },
        "users": [
            {
                "id": "user-001",
                "account_enabled": True,
                "privileged": True,
                "emergency_access": False,
                "mfa_registered": True,
                "last_sign_in_days_ago": 2,
            },
            {
                "id": "emergency-001",
                "account_enabled": True,
                "privileged": True,
                "emergency_access": True,
                "mfa_registered": False,
                "last_sign_in_days_ago": 1,
            },
            {
                "id": "emergency-002",
                "account_enabled": True,
                "privileged": True,
                "emergency_access": True,
                "mfa_registered": False,
                "last_sign_in_days_ago": 1,
            },
        ],
        "devices": [
            {
                "id": "device-001",
                "managed": True,
                "compliant": True,
                "defender_onboarded": True,
                "signature_age_days": 1,
            }
        ],
    }


class AnalysisTests(unittest.TestCase):
    def test_baseline_has_no_findings(self):
        report = analyze_snapshot(baseline())
        self.assertEqual(report["summary"]["findings"], 0)

    def test_privileged_identity_without_mfa_is_critical(self):
        snapshot = baseline()
        snapshot["users"][0]["mfa_registered"] = False
        findings = analyze_snapshot(snapshot)["findings"]
        self.assertEqual(findings[0]["rule_id"], "IDENTITY-001")
        self.assertEqual(findings[0]["severity"], "critical")

    def test_unmanaged_unprotected_device_produces_two_findings(self):
        snapshot = baseline()
        snapshot["devices"][0].update(managed=False, defender_onboarded=False)
        rules = {item["rule_id"] for item in analyze_snapshot(snapshot)["findings"]}
        self.assertEqual(rules, {"ENDPOINT-001", "DEFENDER-001"})

    def test_emergency_account_policy_is_counted(self):
        snapshot = baseline()
        snapshot["users"].pop()
        finding = analyze_snapshot(snapshot)["findings"][0]
        self.assertEqual(finding["rule_id"], "IDENTITY-004")

    def test_invalid_controls_fail_closed(self):
        snapshot = baseline()
        snapshot["controls"]["maximum_signature_age_days"] = "two"
        with self.assertRaises(SnapshotError):
            analyze_snapshot(snapshot)

    def test_markdown_contains_boundary_and_finding(self):
        snapshot = baseline()
        snapshot["devices"][0]["compliant"] = False
        output = render_markdown(analyze_snapshot(snapshot))
        self.assertIn("ENDPOINT-002", output)
        self.assertIn("not proof of compliance", output)

    def test_cli_json_output(self):
        process = subprocess.run(
            [
                sys.executable,
                str(ROOT / "src" / "m365_posture.py"),
                str(ROOT / "samples" / "tenant_snapshot.json"),
                "--format",
                "json",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        report = json.loads(process.stdout)
        self.assertEqual(report["schema_version"], 1)
        self.assertGreater(report["summary"]["findings"], 0)


if __name__ == "__main__":
    unittest.main()
