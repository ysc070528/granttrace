"""Regression tests for v2.8.1 CLI, reporter, validator, remote-ref, and transport fixes."""

from __future__ import annotations

import base64
import contextlib
import hashlib
from html.parser import HTMLParser
import io
import json
import os
import re
import shutil
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from granttrace import cli as api_sentinel
from granttrace import demo
from granttrace.config_validator import ConfigValidator
from granttrace.diff import ResponseDiffEngine
from granttrace.generator import SmartDataGenerator
from granttrace.parser import OpenAPIParser
from granttrace.remote_refs import (
    PinnedIPHTTPSConnection,
    RemoteRefConfig,
    RemoteRefFetcher,
    RemoteRefSecurityError,
    sanitize_ref_url,
)
from granttrace.reporter import SecurityReportGenerator
from granttrace.reproduction import build_reproduction_templates
from granttrace.sarif import SarifReportGenerator
from granttrace.transport import HttpTransport


ROOT = Path(__file__).resolve().parents[1]


class CliAndUxPolishTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="granttrace-v281-cli-")
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def test_help_uses_granttrace_prog_and_disallows_abbreviations(self) -> None:
        import granttrace

        self.assertEqual(granttrace.__version__, api_sentinel.__version__)
        self.assertIs(granttrace.GrantTraceAuditor, api_sentinel.APISentinelAuditor)
        parser = api_sentinel.build_argument_parser()
        self.assertEqual(parser.prog, "granttrace")
        self.assertFalse(parser.allow_abbrev)
        help_text = parser.format_help()
        self.assertTrue(help_text.startswith("usage: granttrace "))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            parser.parse_args(["--authorize"])
        self.assertEqual(ctx.exception.code, 2)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as demo_ctx:
            demo.demo_main(["--read"])
        self.assertEqual(demo_ctx.exception.code, 2)

    def test_dry_run_emits_pure_json_on_stdout_and_quiet_suppresses_banner(self) -> None:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = api_sentinel.main([
                "--spec", str(ROOT / "examples" / "mock-server" / "openapi.json"),
                "--config", str(ROOT / "examples" / "mock-server" / "config.json"),
                "--dry-run",
            ])
        self.assertEqual(code, 0, stderr.getvalue())
        # Must parse directly as JSON without stripping a banner prefix (granttrace --dry-run | jq).
        plan = json.loads(stdout.getvalue())
        self.assertEqual(plan["requests_sent"], 0)
        self.assertIn("safety-first API authorization auditing", stderr.getvalue())

        q_out, q_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(q_out), contextlib.redirect_stderr(q_err):
            q_code = api_sentinel.main([
                "--spec", str(ROOT / "examples" / "mock-server" / "openapi.json"),
                "--config", str(ROOT / "examples" / "mock-server" / "config.json"),
                "--dry-run",
                "--quiet",
            ])
        self.assertEqual(q_code, 0)
        self.assertNotIn("safety-first API authorization auditing", q_out.getvalue() + q_err.getvalue())

    def test_validate_config_reports_invalid_utf8_via_unicode_decode_error(self) -> None:
        bad_cfg = self.folder / "invalid_utf8.json"
        bad_cfg.write_bytes(b"\xff\xfe{\x00}\x00")
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = api_sentinel.run_config_validation(str(bad_cfg), str(ROOT / "examples" / "mock-server" / "openapi.json"))
        self.assertEqual(code, 2)
        self.assertIn("Configuration file must be valid UTF-8", stderr.getvalue())

    def test_omitted_target_is_refused_and_insecure_emits_a_warning(self) -> None:
        spec = self.folder / "spec.json"
        spec.write_text(json.dumps({
            "openapi": "3.0.3",
            "info": {"title": "T", "version": "1.0"},
            "paths": {},
        }), encoding="utf-8")
        cfg = self.folder / "cfg.json"
        cfg.write_text(json.dumps({
            "identities": {
                "owner": {"id": "1", "token": "Bearer owner-tok-1"},
                "visitor": {"id": "2", "token": "Bearer visitor-tok-2"},
                "anonymous": {"id": None, "token": None},
            },
        }), encoding="utf-8")
        html_out = self.folder / "out.html"
        json_out = self.folder / "out.json"
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = api_sentinel.main([
                "--spec", str(spec), "--config", str(cfg),
                "--insecure", "-o", str(html_out), "--export-json", str(json_out),
            ])
        # 3.0: a scan no longer defaults to the bundled mock server's address.
        self.assertEqual(code, 2, stderr.getvalue())
        self.assertIn("A scan needs --target <URL>", stderr.getvalue())
        self.assertFalse(html_out.exists())
        self.assertFalse(json_out.exists())
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = api_sentinel.main([
                "scan", "--spec", str(spec), "--config", str(cfg), "--target", "http://127.0.0.1:9",
                "--insecure", "-o", str(html_out), "--export-json", str(json_out),
            ])
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertIn("TLS certificate verification is disabled (--insecure)", stderr.getvalue())
        exported = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertIs(exported.get("tls_verification"), False)
        self.assertIn("TLS certificate verification was disabled", html_out.read_text(encoding="utf-8"))


class ReporterAndReproductionPolishTests(unittest.TestCase):
    def test_bopla_exposure_summaries_and_reproduction_in_en_and_zh(self) -> None:
        confirmed = {
            "check": "BOPLA_EXPOSURE",
            "type": "BOPLA (Excessive Sensitive Data Exposure)",
            "cwe": "CWE-200",
            "verdict": "CONFIRMED",
            "endpoint": "GET /api/users/{id}",
            "evidence": {
                "target_url": "https://example.test/api/users/1001",
                "exposed_sensitive_paths": ["salary", "ssn"],
                "missing_evidence": [],
            },
        }
        for lang in ("en", "zh-CN"):
            summary = SecurityReportGenerator._summarize(confirmed, lang=lang)
            self.assertIn("salary, ssn", summary["summary"])
            self.assertIn("Visitor", summary["summary"])
            self.assertNotIn("未记录身份", summary["summary"])
            self.assertNotIn("unrecorded identity", summary["summary"])
            self.assertNotIn("摘要不足", summary["verification"])
            self.assertNotIn("incomplete", summary["verification"])
            templates = build_reproduction_templates(
                [confirmed], {"Authorization": "Bearer VISITOR_SECRET"}, lang=lang,
            )
            self.assertIn(0, templates)
            self.assertIn("<VISITOR_TOKEN>", templates[0].command)

        suspicious = {
            "check": "BOPLA_EXPOSURE",
            "verdict": "SUSPICIOUS",
            "endpoint": "GET /api/users/{id}",
            "evidence": {
                "target_url": "https://example.test/api/users/1001",
                "exposed_sensitive_paths": ["email"],
                "missing_evidence": ["visitor_self_baseline"],
            },
        }
        en_susp = SecurityReportGenerator._summarize(suspicious, lang="en")
        self.assertIn("email", en_susp["summary"])
        self.assertIn("visitor_self_baseline", en_susp["verification"])

    def test_rbac_summary_names_tested_role_and_reproduction_uses_role_headers(self) -> None:
        finding = {
            "check": "RBAC",
            "type": "BFLA (RBAC Matrix Privilege Violation)",
            "cwe": "CWE-285",
            "verdict": "CONFIRMED",
            "endpoint": "GET /api/admin/settings",
            "evidence": {
                "target_url": "https://example.test/api/admin/settings",
                "rbac_role": "operator",
                "role": "support",
                "required_role": "admin",
                "privileged_role": "superadmin",
                "decision_evidence": {
                    "owner_baseline_valid": True,
                    "anonymous_denial_body_clean": True,
                    "matched_private_data_paths": ["secret_key"],
                    "role_policy": {
                        "required_role": "admin",
                        "owner_role": "admin",
                        "visitor_role": "support",
                    },
                },
            },
        }
        for lang in ("en", "zh-CN"):
            summary = SecurityReportGenerator._summarize(finding, lang=lang)
            self.assertIn("operator", summary["summary"])
            self.assertIn("admin", summary["summary"])
            self.assertNotIn("Visitor", summary["summary"])
            self.assertIn("superadmin", summary["verification"])

        # Without role_headers, RBAC finding must NOT fall back to Visitor placeholders.
        omitted = build_reproduction_templates([finding], {"Authorization": "Bearer VISITOR_TOK"})
        self.assertEqual(omitted, {})

        # With role_headers, RBAC finding uses role-specific placeholders and redacts role secrets.
        built = build_reproduction_templates(
            [finding],
            {"Authorization": "Bearer VISITOR_TOK"},
            role_headers={"operator": {"X-Role-Token": "SECRET_OPERATOR_VALUE"}},
            lang="en",
        )
        self.assertIn(0, built)
        self.assertIn("<ROLE_OPERATOR_X_ROLE_TOKEN>", built[0].command)
        self.assertNotIn("VISITOR", built[0].command)
        self.assertNotIn("SECRET_OPERATOR_VALUE", built[0].command)
        self.assertIn("operator", built[0].note)

    def test_mass_assignment_secure_with_state_authority_has_no_false_disclaimer(self) -> None:
        item = {
            "check": "MASS_ASSIGNMENT",
            "verdict": "SECURE",
            "evidence": {
                "field": "role",
                "target_url": "http://127.0.0.1:9000/api/users/1002/nickname",
                "verification_scope": "Authoritatively checked against in-process demo store",
                "rollback_verified": True,
            },
        }
        en = SecurityReportGenerator._summarize(item, lang="en")
        zh = SecurityReportGenerator._summarize(item, lang="zh-CN")
        self.assertIn("authoritative state confirmed", en["verification"])
        self.assertNotIn("cannot prove non-persistence", en["verification"])
        self.assertIn("确认所测字段未出现持久变化", zh["verification"])
        self.assertNotIn("普通 GET 和一致性声明不能单独支持", zh["verification"])

    def test_csp_sha256_matches_inline_script_and_none_fields_do_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.html"
            SecurityReportGenerator.generate(
                stats={
                    "coverage_pct": None,
                    "conclusive_coverage_pct": None,
                    "total_endpoints": None,
                    "confirmed": None,
                    "error_count": None,
                    "inconclusive_count": None,
                },
                findings=[],
                target_url="https://example.test",
                output_path=str(out),
                results=[{"endpoint": "GET /items/{id}", "check": "BOLA", "verdict": "SECURE"}],
                rbac_matrix={"GET /items/{id}": {"roles": None}},
                isolation_notice={"shared_gateway_headers": None, "shared_in_scan": None},
                lang="en",
            )
            html_text = out.read_text(encoding="utf-8")
        self.assertIn('<html lang="en">', html_text)
        csp_match = re.search(r"script-src 'sha256-([^']+)'", html_text)
        self.assertIsNotNone(csp_match)

        class _ScriptCollector(HTMLParser):
            def __init__(self) -> None:
                super().__init__()
                self._in_script = False
                self.chunks: list[str] = []

            def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                if tag.lower() == "script":
                    self._in_script = True

            def handle_endtag(self, tag: str) -> None:
                if tag.lower() == "script":
                    self._in_script = False

            def handle_data(self, data: str) -> None:
                if self._in_script:
                    self.chunks.append(data)

        collector = _ScriptCollector()
        collector.feed(html_text)
        self.assertTrue(collector.chunks)
        script_text = "".join(collector.chunks)
        assert csp_match is not None
        expected_b64 = base64.b64encode(
            hashlib.sha256(script_text.encode("utf-8")).digest()
        ).decode("ascii")
        self.assertEqual(csp_match.group(1), expected_b64)

    @unittest.skipUnless(shutil.which("node"), "Node.js optional for English offline script test")
    def test_english_report_interactive_filter_and_copy_script(self) -> None:
        finding = {
            "cwe": "CWE-639",
            "verdict": "CONFIRMED",
            "endpoint": "GET /api/users/{id}",
            "evidence": {"target_url": "https://example.test/api/users/1001"},
        }
        templates = build_reproduction_templates([finding], {"Authorization": "Bearer SECRET_TOK"}, lang="en")
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "en.html"
            SecurityReportGenerator.generate(
                {}, [finding], "https://example.test", str(out),
                results=[{"endpoint": "GET /api/users/{id}", "check": "BOLA", "verdict": "CONFIRMED"}],
                reproduction_templates=templates, lang="en",
            )
            html_text = out.read_text(encoding="utf-8")
        self.assertIn("Copy cURL", html_text)
        self.assertIn("Endpoint results 1/1 · Confirmed findings 1/1", html_text)


class ValidatorRemoteRefAndTransportPolishTests(unittest.TestCase):
    def test_role_id_parameters_and_control_characters_are_validated(self) -> None:
        cfg = {
            "identities": {
                "owner": {"id": "1", "token": "Bearer owner-valid"},
                "visitor": {"id": "2", "token": "Bearer visitor-valid", "headers": {"Bad Header": "v"}},
                "anonymous": {"id": None, "token": None},
                "roles": {
                    "auditor": {
                        "id": True,
                        "parameters": ["not", "a", "dict"],
                        "token": "Bearer role\x00bad",
                    }
                },
            },
            "read_authorizations": ["GET /a", "GET /a"],
        }
        result = ConfigValidator.validate(cfg)
        self.assertFalse(result.is_valid)
        paths = {issue.path for issue in result.errors}
        self.assertIn("identities.roles.auditor.id", paths)
        self.assertIn("identities.roles.auditor.parameters", paths)
        self.assertIn("identities.roles.auditor.token", paths)
        self.assertIn("identities.visitor.headers.Bad Header", paths)
        warn_paths = {issue.path for issue in result.warnings}
        self.assertIn("read_authorizations[1]", warn_paths)

    def test_remote_ref_port_zero_invalid_ports_ipv6_host_and_sanitize_url(self) -> None:
        self.assertEqual(sanitize_ref_url("user:secret@host/a.yaml"), "host/a.yaml")
        self.assertEqual(sanitize_ref_url("user:secret@host:8443/a.yaml?token=xyz"), "host:8443/a.yaml?token=[REDACTED]")
        with self.assertRaises(RemoteRefSecurityError):
            RemoteRefConfig(allow_loopback_for_testing=True)

        cfg = RemoteRefConfig.create(allow_remote_refs=True, remote_ref_hosts=["schemas.example.com", "2001:4860:4860::8888"])
        fetcher = RemoteRefFetcher(cfg)
        for bad_url in (
            "https://schemas.example.com:0/spec.yaml",
            "https://schemas.example.com:99999/spec.yaml",
            "https://schemas.example.com:abc/spec.yaml",
        ):
            with self.subTest(url=bad_url), self.assertRaises(RemoteRefSecurityError):
                fetcher.validate_ref_url(bad_url)

        captured_headers = {}

        class FakeResp:
            status = 200
            reason = "OK"

            def __init__(self) -> None:
                self._stream = io.BytesIO(b'{"type": "object"}')

            def getheader(self, name, default=None):
                return "application/json" if name.lower() == "content-type" else default

            def read(self, amt=None):
                return self._stream.read(amt)

        def fake_request(conn_self, method, path, headers=None):
            captured_headers.update(headers or {})

        with patch("granttrace.remote_refs.resolve_safe_ips", return_value=["2001:4860:4860::8888"]), \
             patch.object(PinnedIPHTTPSConnection, "connect", return_value=None), \
             patch.object(PinnedIPHTTPSConnection, "request", new=fake_request), \
             patch.object(PinnedIPHTTPSConnection, "getresponse", return_value=FakeResp()), \
             patch.object(PinnedIPHTTPSConnection, "close", return_value=None):
            doc = fetcher.fetch_document("https://[2001:4860:4860::8888]/schema.json")
        self.assertEqual(doc, {"type": "object"})
        self.assertEqual(captured_headers.get("Host"), "[2001:4860:4860::8888]")

    def test_transport_ignores_env_proxy_by_default_and_enforces_wall_clock_deadline(self) -> None:
        # 1. Slowloris server dripping 1 byte every 40ms must abort at wall-clock timeout (~0.18s).
        ready = threading.Event()
        stop = threading.Event()

        def slow_server(srv: socket.socket) -> None:
            ready.set()
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.recv(1024)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":\"")
                    while not stop.is_set():
                        time.sleep(0.04)
                        conn.sendall(b"x")
                except OSError:
                    pass

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            thread = threading.Thread(target=slow_server, args=(srv,), daemon=True)
            thread.start()
            ready.wait(timeout=2)
            try:
                with patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1", "http_proxy": "http://127.0.0.1:1"}):
                    transport = HttpTransport(
                        request_delay=0, request_timeout=0.2, max_response_bytes=4096, insecure_ssl=False,
                    )
                    started = time.monotonic()
                    res = transport.send("GET", f"http://127.0.0.1:{port}/items/1", {})
                    elapsed = time.monotonic() - started
                self.assertEqual(res.status, 0)
                self.assertIsNotNone(res.error)
                self.assertIn("TimeoutError", res.error or "")
                self.assertLess(elapsed, 2.0)
            finally:
                stop.set()
                thread.join(timeout=1)

    def test_json_boolean_vs_int_equality_parser_guards_and_sarif_fingerprints(self) -> None:
        merged = SmartDataGenerator._merge_constraints({"const": True}, {"const": 1})
        self.assertEqual(merged["enum"], [])
        self.assertEqual(ResponseDiffEngine._structure_similarity(True, 1), 0.0)
        self.assertEqual(ResponseDiffEngine._structure_similarity(True, True), 1.0)
        combined = OpenAPIParser._merge_all_of({"properties": None, "required": None},
                                               {"properties": {"id": {"type": "string"}}, "required": ["id"]})
        self.assertEqual(combined["properties"], {"id": {"type": "string"}})
        self.assertEqual(combined["required"], ["id"])

        with tempfile.TemporaryDirectory() as d:
            deep_spec = Path(d) / "deep.json"
            deep_spec.write_text("{" * 1500 + "}" * 1500, encoding="utf-8")
            with self.assertRaises(ValueError):
                OpenAPIParser(str(deep_spec))

            query_spec = Path(d) / "query.json"
            query_spec.write_text(json.dumps({
                "openapi": "3.0.3",
                "paths": {"/a": {"get": {"responses": {"200": {"$ref": "other.json?api_key=SECRET_Q_VAL"}}}}},
            }), encoding="utf-8")
            parser = OpenAPIParser(str(query_spec))
            with self.assertRaises(ValueError) as ctx:
                parser.resolve_ref("other.json?api_key=SECRET_Q_VAL")
            self.assertNotIn("SECRET_Q_VAL", str(ctx.exception))
            self.assertIn("[REDACTED]", str(ctx.exception))

            sarif_path = Path(d) / "out.sarif"
            SarifReportGenerator.generate(
                [
                    {"check": "BOLA", "endpoint": "GET /a/{id}", "verdict": "CONFIRMED"},
                    {"check": "BOLA", "endpoint": "GET /b/{id}", "verdict": "CONFIRMED"},
                ],
                "https://api.example.test",
                str(sarif_path),
            )
            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
            self.assertEqual(rule["defaultConfiguration"], {"level": "error"})
            self.assertIn("helpUri", rule)
            self.assertIn("security-severity", rule["properties"])
            fps = [r["partialFingerprints"]["granttraceFindingKey/v1"] for r in sarif["runs"][0]["results"]]
            self.assertEqual(len(set(fps)), 2)


if __name__ == "__main__":
    unittest.main()
