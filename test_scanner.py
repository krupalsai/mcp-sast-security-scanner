"""Tests for the MCP SAST scanner. Run: python3 -m unittest -v"""

import json
import unittest
from pathlib import Path

from scanner import scan_text, scan_path, parse_requirements, build_report
from mcp_server import handle_message

HERE = Path(__file__).parent
FIXTURES = HERE / "fixtures"


def types_of(findings):
    return sorted({f["type"] for f in findings})


class TestPythonScanning(unittest.TestCase):
    def test_vuln_python_catches_all_four_classes(self):
        text = (FIXTURES / "vuln_app.py").read_text()
        findings = scan_text(text, "vuln_app.py")
        self.assertEqual(
            types_of(findings),
            ["hardcoded_secret", "sql_injection", "ssrf", "xss"])

    def test_clean_python_has_zero_findings(self):
        text = (FIXTURES / "clean_app.py").read_text()
        self.assertEqual(scan_text(text, "clean_app.py"), [])

    def test_parameterized_query_not_flagged(self):
        code = 'cursor.execute("SELECT * FROM t WHERE id = ?", (uid,))'
        self.assertEqual(scan_text(code, "a.py"), [])

    def test_percent_formatted_sql_flagged(self):
        code = 'cursor.execute("SELECT * FROM t WHERE id = %s" % uid)'
        self.assertIn("sql_injection", types_of(scan_text(code, "a.py")))

    def test_flask_test_client_not_flagged_as_ssrf(self):
        # Regression: scanning pallets/flask live flagged its test
        # client (client.get) as SSRF. A test client makes no outbound
        # HTTP request, so it must not be flagged.
        code = 'def test_home(client):\n    rv = client.get("/")\n    assert rv.status_code == 200'
        self.assertEqual(scan_text(code, "test_app.py"), [])

    def test_env_secret_not_flagged(self):
        code = 'import os\napi_key = os.environ["API_KEY"]'
        self.assertEqual(scan_text(code, "a.py"), [])


class TestJavaScriptScanning(unittest.TestCase):
    def test_vuln_js_catches_xss_sqli_secret_ssrf(self):
        text = (FIXTURES / "vuln_page.js").read_text()
        findings = scan_text(text, "vuln_page.js")
        self.assertEqual(
            types_of(findings),
            ["hardcoded_secret", "sql_injection", "ssrf", "xss"])

    def test_safe_js_not_flagged(self):
        code = 'el.textContent = userText;\nfetch("https://api.example.com/x");'
        self.assertEqual(scan_text(code, "a.js"), [])


class TestReportShape(unittest.TestCase):
    def test_every_finding_has_required_fields(self):
        report = scan_path(FIXTURES)
        self.assertGreater(report["total_findings"], 0)
        for f in report["findings"]:
            for key in ("type", "file", "line", "severity", "evidence", "fix"):
                self.assertIn(key, f)
            self.assertGreater(f["line"], 0)

    def test_secret_values_are_redacted(self):
        report = scan_path(FIXTURES)
        blob = json.dumps(report)
        self.assertNotIn("supersecretpassword1", blob)
        self.assertNotIn("sk-live-1234567890abcdef", blob)

    def test_summary_counts_match_findings(self):
        report = scan_path(FIXTURES)
        self.assertEqual(report["total_findings"], len(report["findings"]))
        self.assertEqual(sum(report["by_type"].values()), report["total_findings"])


class TestDependencies(unittest.TestCase):
    def test_parse_requirements(self):
        deps = parse_requirements("requests==2.31.0\n# comment\nflask>=2.0\ndjango==4.2.1\n")
        self.assertEqual(deps, [("requests", "2.31.0"), ("django", "4.2.1")])


class TestMcpServer(unittest.TestCase):
    def test_initialize(self):
        resp = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(resp["result"]["serverInfo"]["name"], "mcp-sast-scanner")

    def test_tools_list(self):
        resp = handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(names, ["scan_local_path", "scan_github_repo"])

    def test_tools_call_scan(self):
        resp = handle_message({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "scan_local_path",
                       "arguments": {"path": str(FIXTURES)}}})
        report = json.loads(resp["result"]["content"][0]["text"])
        self.assertGreater(report["total_findings"], 0)
        self.assertEqual(report["files_scanned"], 3)

    def test_unknown_tool_errors_cleanly(self):
        resp = handle_message({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "nope", "arguments": {}}})
        self.assertIn("error", resp)


if __name__ == "__main__":
    unittest.main()
