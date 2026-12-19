"""Unit tests verifying core bugfixes and security hardening."""
from __future__ import annotations
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class TestTargetParser(unittest.TestCase):
    def test_plain_ip_not_cidr(self):
        from core.target import parse_target
        t = parse_target("192.168.1.10")
        self.assertEqual(t.type, "ip")
        self.assertEqual(t.host, "192.168.1.10")

    def test_cidr_parsed_correctly(self):
        from core.target import parse_target
        t = parse_target("10.0.0.0/24")
        self.assertEqual(t.type, "cidr")
        self.assertEqual(t.value, "10.0.0.0/24")

    def test_host_port_and_url(self):
        from core.target import parse_target
        hp = parse_target("example.com:8443")
        self.assertEqual(hp.type, "host_port")
        self.assertEqual(hp.port, 8443)
        u = parse_target("https://example.com:8443/app")
        self.assertEqual(u.type, "url")
        self.assertEqual(u.host, "example.com")
        self.assertEqual(u.port, 8443)


class TestHtmlDashboardSecurity(unittest.TestCase):
    def test_xss_escaped_in_dashboard(self):
        from output.html_dashboard import generate_dashboard
        target = SimpleNamespace(value="<script>alert(1)</script>", type="domain")
        finding = SimpleNamespace(
            severity="high",
            tool="nuclei",
            finding_type="xss",
            title="</script><script>alert(2)</script>",
            host="example.com",
            port=443,
            url="https://example.com",
            cve_ids=[],
            cvss_score=7.5,
            description="<img src=x onerror=alert(3)>",
            remediation="Escape output",
        )
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            generate_dashboard([finding], [], 1, target, out)
            html = (out / "dashboard.html").read_text(encoding="utf-8")
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
            self.assertNotIn("</script><script>alert(2)</script>", html)
            self.assertIn("\\u003c/script\\u003e", html)


class TestUtilsFixes(unittest.TestCase):
    def test_auth_does_not_mutate_headers_and_blocks_traversal(self):
        from utils.auth import AuthProfile, load_auth
        prof = AuthProfile(headers={"X-Test": "1"}, bearer_token="tok")
        kw = prof.requests_kwargs()
        self.assertEqual(kw["headers"]["Authorization"], "Bearer tok")
        self.assertNotIn("Authorization", prof.headers)
        with self.assertRaises(ValueError):
            load_auth("../../config")

    def test_threat_model_multiword_stride(self):
        from utils.threat_model import generate_stride_model
        assets = [SimpleNamespace(tech_stack=["WordPress", "React", "Django"])]
        res = generate_stride_model([], assets, SimpleNamespace(value="example.com"), 1)
        categories = {t["stride"] for t in res["additional_threats"]}
        self.assertIn("Elevation of Privilege", categories)
        self.assertIn("Information Disclosure", categories)
        self.assertIn("Denial of Service", categories)

    def test_plugin_loader_idempotent(self):
        from plugins.loader import load_plugins, get_plugins
        load_plugins()
        count1 = len(get_plugins(2)) + len(get_plugins(4))
        load_plugins()
        count2 = len(get_plugins(2)) + len(get_plugins(4))
        self.assertEqual(count1, count2)

    def test_soft_404_filter(self):
        from stages.stage4b_secrets import _is_soft_404_or_invalid
        self.assertTrue(_is_soft_404_or_invalid("/.env", "<!DOCTYPE html><html>404</html>", "text/html"))
        self.assertFalse(_is_soft_404_or_invalid("/.env", "DB_PASS=secret123", "text/plain"))
        self.assertTrue(_is_soft_404_or_invalid("/.git/HEAD", "<html>Not Found</html>", "text/html"))
        self.assertFalse(_is_soft_404_or_invalid("/.git/HEAD", "ref: refs/heads/main\n", "text/plain"))

    def test_exploit_chain_stub_and_providers(self):
        from utils.exploit_chain import _stub_chain, CHAIN_PROVIDERS
        self.assertIn("google", CHAIN_PROVIDERS)
        out = _stub_chain({
            "chain_steps": [{"step": "initial_access", "findings": [{"sev": "high", "title": "SQLi"}]}]
        })
        self.assertIn("\n", out)


class TestDbPipelineAndGraph(unittest.TestCase):
    def setUp(self):
        from sqlalchemy import create_engine
        from sqlalchemy.orm import Session
        from core.db import Base
        self.engine = create_engine("sqlite:///:memory:", future=True)
        Base.metadata.create_all(self.engine)
        self.session = Session(self.engine)

    def tearDown(self):
        self.session.close()

    def test_exploit_chain_saves_native_json(self):
        from core.db import Target, Scan, Finding, AttackPath
        from utils.exploit_chain import build_exploit_chain
        tgt = Target(input="example.com", target_type="domain")
        self.session.add(tgt); self.session.commit()
        sc = Scan(target_id=tgt.id, status="running")
        self.session.add(sc); self.session.commit()
        f = Finding(scan_id=sc.id, tool="sqlmap", finding_type="sql_injection",
                    title="SQLi", severity="high", host="example.com")
        self.session.add(f); self.session.commit()

        with patch("utils.exploit_chain._run_chain_llm", return_value="ok"):
            build_exploit_chain([f], [], tgt, sc.id, session=self.session)

        ap = self.session.query(AttackPath).filter_by(scan_id=sc.id).first()
        self.assertIsNotNone(ap)
        self.assertIsInstance(ap.techniques, list)
        self.assertIsInstance(ap.chain_json, dict)

    def test_attack_graph_attaches_port_to_ip(self):
        import asyncio
        from core.db import Target, Scan, Asset
        from web.api_extra import get_attack_graph
        tgt = Target(input="example.com", target_type="domain")
        self.session.add(tgt); self.session.commit()
        sc = Scan(target_id=tgt.id, status="done")
        self.session.add(sc); self.session.commit()
        ip_a = Asset(scan_id=sc.id, asset_type="ip", value="1.2.3.4", source_tool="dnsx")
        port_a = Asset(scan_id=sc.id, asset_type="port", value="1.2.3.4", port=443, protocol="tcp", source_tool="nmap")
        self.session.add_all([ip_a, port_a]); self.session.commit()

        with patch("core.db.get_session", return_value=self.session), \
             patch.object(self.session, "close", lambda: None):
            graph = asyncio.run(get_attack_graph(sc.id))

        port_edges = [e for e in graph["edges"] if e["target"] == f"port_{port_a.id}"]
        self.assertEqual(len(port_edges), 1)
        self.assertEqual(port_edges[0]["source"], f"ip_{ip_a.id}")


if __name__ == "__main__":
    unittest.main()
