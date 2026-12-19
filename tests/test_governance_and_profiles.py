"""Unit tests for policy engine, scan profiles, retention pruning, and UI wiring."""
from __future__ import annotations
from datetime import datetime, timedelta
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class TestPolicyAndProfiles(unittest.TestCase):
    def test_policy_blocks_kev_on_crown_jewel_and_flags_sla(self):
        from utils.policy_engine import evaluate_policy
        now = datetime.utcnow()
        assets = [SimpleNamespace(value="payments.example.com", asset_type="subdomain", criticality="crown_jewel")]
        findings = [
            SimpleNamespace(
                id=1,
                title="KEV RCE",
                severity="critical",
                host="payments.example.com",
                url="https://payments.example.com",
                in_cisa_kev=True,
                is_suppressed=False,
                created_at=now - timedelta(days=10),
            )
        ]
        res = evaluate_policy(findings, assets, now=now)
        self.assertFalse(res["passed"])
        rules = {v["rule"] for v in res["violations"]}
        self.assertIn("max_critical", rules)
        self.assertIn("block_kev_on_crown_jewel", rules)
        self.assertEqual(res["warnings"][0]["rule"], "sla_breach")

    def test_scan_profiles_valid_and_invalid(self):
        from utils.profiles import get_profile
        stealth = get_profile("stealth")
        self.assertTrue(stealth["fast"])
        self.assertIn("1", stealth["default_stages"])
        with self.assertRaises(ValueError):
            get_profile("nonexistent")

    def test_web_ui_contains_new_panels(self):
        html = (ROOT / "web" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn("loadChokePoints", html)
        self.assertIn("loadDriftAndDiff", html)
        self.assertIn("askCopilot", html)
        self.assertIn("reverifyDP", html)
        self.assertIn("fmt=sarif", html)


if __name__ == "__main__":
    unittest.main()
