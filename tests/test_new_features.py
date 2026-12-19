"""Unit tests for newly added features."""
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


class TestSarifExport(unittest.TestCase):
    def test_sarif_v210_structure(self):
        from output.sarif_export import export_sarif
        target = SimpleNamespace(value="example.com", type="domain")
        f = SimpleNamespace(
            tool="nuclei",
            finding_type="xss",
            title="Reflected XSS",
            severity="high",
            host="example.com",
            url="https://example.com/search?q=1",
            description="XSS found",
            remediation="Encode output",
            cve_ids=["CVE-2024-0001"],
            cvss_score=7.4,
            correlated_confidence=90,
            fingerprint_hash="abc123",
        )
        with tempfile.TemporaryDirectory() as td:
            p = export_sarif([f], 42, target, Path(td))
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "2.1.0")
            run = data["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "Aarchai")
            self.assertEqual(len(run["results"]), 1)
            self.assertEqual(run["results"][0]["level"], "error")
            self.assertEqual(run["results"][0]["properties"]["correlated_confidence"], 90)


class TestVerifierAndAuthRefresh(unittest.TestCase):
    def test_verify_cors_and_git_exposed(self):
        from utils.verifier import verify_findings
        f_cors = SimpleNamespace(id=1, finding_type="cors_misconfiguration", url="https://example.com", title="CORS", raw_output="", triage_status="unreviewed")
        f_git = SimpleNamespace(id=2, finding_type="git_exposed", url="https://example.com/.git/HEAD", title="Git", raw_output="", triage_status="unreviewed")

        def fake_get(url, **kwargs):
            m = MagicMock()
            if ".git/HEAD" in url:
                m.status_code = 200
                m.text = "ref: refs/heads/main\n"
            else:
                m.status_code = 200
                m.headers = {
                    "Access-Control-Allow-Origin": "https://verify-cors.aarchai.invalid",
                    "Access-Control-Allow-Credentials": "true",
                }
            return m

        with patch("utils.verifier.requests.get", side_effect=fake_get):
            count = verify_findings([f_cors, f_git])
        self.assertEqual(count, 2)
        self.assertEqual(f_cors.triage_status, "confirmed")
        self.assertIn("[Verified]", f_git.raw_output)

    def test_auth_refresh_updates_token_and_cookies(self):
        from utils.auth import AuthProfile
        prof = AuthProfile(login_url="https://example.com/auth", token_json_path="data.token")
        resp = MagicMock()
        resp.cookies = {"sid": "xyz"}
        resp.headers = {"Content-Type": "application/json"}
        resp.json.return_value = {"data": {"token": "new-jwt-token"}}
        with patch("requests.post", return_value=resp):
            ok = prof.refresh_session()
        self.assertTrue(ok)
        self.assertEqual(prof.bearer_token, "new-jwt-token")
        self.assertIn("sid=xyz", prof.cookies)


class TestNotifierAndStage15(unittest.TestCase):
    def test_notifier_threshold_and_kev(self):
        from utils.notifier import filter_alertable_findings, _build_summary
        items = [
            {"severity": "low", "title": "Low", "host": "a"},
            {"severity": "low", "title": "Low KEV", "host": "a", "in_cisa_kev": True},
            {"severity": "high", "title": "High", "host": "a"},
        ]
        matched = filter_alertable_findings(items, min_severity="high")
        self.assertEqual(len(matched), 2)
        summary = _build_summary("example.com", 1, matched, [], [items[2]])
        self.assertIn("\n", summary)
        self.assertIn("[KEV]", summary)

    def test_stage15_registered(self):
        from stages.runner import STAGE_MAP, STAGE_LABELS
        self.assertEqual(STAGE_MAP["15"], "stages.stage15_container")
        self.assertEqual(STAGE_MAP["container"], "stages.stage15_container")
        self.assertIn("15", STAGE_LABELS)


if __name__ == "__main__":
    unittest.main()
