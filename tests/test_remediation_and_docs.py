"""Unit tests for strict remediation engine, Web UI auth modal, and docs."""
from __future__ import annotations
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class TestStrictRemediationEngine(unittest.TestCase):
    def test_generates_strict_steps_and_verify_cmd(self):
        from utils.remediation_engine import generate_remediation_plan
        assets = [SimpleNamespace(value="api.example.com", asset_type="subdomain", criticality="crown_jewel")]
        f1 = SimpleNamespace(
            id=1,
            finding_type="git_exposed",
            title="Exposed .git/HEAD",
            severity="critical",
            host="api.example.com",
            port=443,
            url="https://api.example.com/.git/HEAD",
            cve_ids=[],
            remediation="",
            is_suppressed=False,
            in_cisa_kev=False,
            exploit_available=False,
            correlated_confidence=95,
            tool="aarchai-scanner",
        )
        f2 = SimpleNamespace(
            id=2,
            finding_type="cors_misconfiguration",
            title="CORS Reflection",
            severity="high",
            host="api.example.com",
            port=443,
            url="https://api.example.com/v1/me",
            cve_ids=["CVE-2024-9999"],
            remediation="",
            is_suppressed=False,
            in_cisa_kev=False,
            exploit_available=False,
            correlated_confidence=85,
            tool="aarchai-api",
        )
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            plan = generate_remediation_plan([f1, f2], assets, out_dir=out, enrich_db=True)
            self.assertEqual(plan["total_items"], 2)
            self.assertTrue((out / "remediation_plan.json").exists())
            self.assertTrue((out / "remediation_plan.md").exists())
            self.assertIn("deny all", f1.remediation)
            self.assertIn("curl -i -sS", f1.remediation)
            self.assertIn("CVE-2024-9999", f2.remediation)

    def test_ui_auth_and_remediation_tab_present(self):
        html = (ROOT / "web" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn("promptAuthToken", html)
        self.assertIn("loadRemediationPlan", html)
        env_ex = (ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("AARCHAI_WEB_AUTH_ENABLED", env_ex)
        self.assertIn("GOOGLE_API_KEY", env_ex)


if __name__ == "__main__":
    unittest.main()
