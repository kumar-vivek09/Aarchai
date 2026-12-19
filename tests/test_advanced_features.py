"""Unit tests for the 6 differentiating security platform features."""
from __future__ import annotations
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class TestCriticalityAndChokePoints(unittest.TestCase):
    def test_criticality_inference_and_risk_scoring(self):
        from utils.criticality import infer_asset_criticality, compute_business_risk
        self.assertEqual(infer_asset_criticality("payments-api.example.com"), "crown_jewel")
        self.assertEqual(infer_asset_criticality("staging-app.example.com"), "staging")
        self.assertEqual(infer_asset_criticality("dev-sandbox.example.com"), "dev")

        f_crown = SimpleNamespace(severity="high", host="payments-api.example.com", url="", in_cisa_kev=True, exploit_available=True, correlated_confidence=95)
        f_dev = SimpleNamespace(severity="high", host="dev-sandbox.example.com", url="", in_cisa_kev=False, exploit_available=False, correlated_confidence=50)
        r_crown = compute_business_risk(f_crown)
        r_dev = compute_business_risk(f_dev)
        self.assertEqual(r_crown["criticality"], "crown_jewel")
        self.assertGreater(r_crown["business_risk_score"], r_dev["business_risk_score"])

    def test_choke_point_optimizer_ranks_highest_impact(self):
        from utils.choke_points import compute_choke_points
        assets = [
            SimpleNamespace(id=1, asset_type="subdomain", value="api.example.com", criticality="crown_jewel"),
            SimpleNamespace(id=2, asset_type="subdomain", value="web.example.com", criticality="production"),
            SimpleNamespace(id=3, asset_type="subdomain", value="dev.example.com", criticality="dev"),
        ]
        f1 = SimpleNamespace(id=10, title="Shared CORS", severity="high", host="api.example.com", url="https://api.example.com", is_suppressed=False, in_cisa_kev=True, exploit_available=True, correlated_confidence=90)
        f2 = SimpleNamespace(id=11, title="Dev Info", severity="low", host="dev.example.com", url="https://dev.example.com", is_suppressed=False, in_cisa_kev=False, exploit_available=False, correlated_confidence=50)
        with tempfile.TemporaryDirectory() as td:
            res = compute_choke_points([f1, f2], assets, target_label="example.com", out_dir=Path(td))
            self.assertEqual(res["total_paths"], 2)
            self.assertEqual(res["choke_points"][0]["finding_id"], 10)
            self.assertTrue((Path(td) / "choke_points.json").exists())


class TestEvidenceBundleAndReverify(unittest.TestCase):
    def test_evidence_bundle_and_reverify_resolved(self):
        from utils.verifier import verify_findings, reverify_finding
        f = SimpleNamespace(
            id=7,
            finding_type="git_exposed",
            url="https://example.com/.git/HEAD",
            title="Git Exposed",
            raw_output="",
            triage_status="unreviewed",
            is_suppressed=False,
            evidence_bundle=None,
        )
        m_vuln = MagicMock(status_code=200, text="ref: refs/heads/main\n")
        with patch("utils.verifier.requests.get", return_value=m_vuln):
            count = verify_findings([f])
        self.assertEqual(count, 1)
        self.assertIsNotNone(f.evidence_bundle)
        self.assertIn("curl", f.evidence_bundle["curl_command"])

        m_fixed = MagicMock(status_code=404, text="Not Found")
        with patch("utils.verifier.requests.get", return_value=m_fixed):
            res = reverify_finding(f)
        self.assertEqual(res["status"], "resolved")
        self.assertFalse(res["still_vulnerable"])
        self.assertTrue(f.is_suppressed)


class TestHypothesisGeneration(unittest.TestCase):
    def test_generates_context_driven_hypotheses(self):
        from utils.hypothesis_engine import generate_hypotheses
        assets = [SimpleNamespace(asset_type="url", value="https://example.com", tech_stack=["WordPress", "Spring"])]
        findings = [SimpleNamespace(id=1, finding_type="api_spec_exposed", title="Swagger", url="https://example.com/swagger.json", is_suppressed=False)]
        hyps = generate_hypotheses(findings, assets, "example.com")
        ids = {h["id"] for h in hyps}
        self.assertIn("wp_user_enum", ids)
        self.assertIn("spring_actuator_env", ids)
        self.assertIn("api_graphql_probe", ids)


if __name__ == "__main__":
    unittest.main()
