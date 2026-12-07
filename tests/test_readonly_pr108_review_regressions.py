"""Regression tests for PR #108 review findings on read-authorization boundaries and audit accounting.

Covers:
1. Out-of-scope GET/HEAD URLs (different host, port, scheme, or outside the target base path) are
   refused at the auditor and transport read gates with zero loopback requests and zero
   transport_attempts, even when the path matches a READ or operator-authorized operation.
2. Per-operation read_authorization attempt accounting attributes requests to the most specific
   matching route regardless of OpenAPI path declaration order, records 0 when header preparation
   fails before transport, and counts each real transport attempt across HTTP 429 retries.
3. granttrace diff incorporates each operation's effective read authorization into keyed policy
   fingerprints and report-level policy comparison, flagging changes from read_authorizations or
   --authorize-unverified-reads and explicitly surfacing missing evidence on earlier reports.
4. Hard path write signals outrank metadata write signals in classify_read_operation / read_decision,
   keeping --init-config (not_releasable), --validate-config, --dry-run and scan reports aligned.
"""

from __future__ import annotations

import copy
import json
import os
import secrets
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, List, Tuple
from unittest.mock import patch

import granttrace.scan_safety as scan_safety
from granttrace.auditor import APISentinelAuditor
from granttrace.config_scaffold import build_config_scaffold
from granttrace.config_validator import ConfigValidator
from granttrace.report_diff import compare_reports
from tests import readonly_round4_support as support


class _RateLimitThenOkRecorder:
    """Loopback server returning 429 (Retry-After: 0) ``failures`` times before answering 200 OK."""

    def __init__(self, failures: int = 2) -> None:
        self.requests: List[Tuple[str, str]] = []
        lock = threading.Lock()
        seen = self.requests

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                return

            def _handle(self) -> None:
                with lock:
                    seen.append((self.command, self.path))
                    idx = len(seen)
                if idx <= failures:
                    payload = b'{"error":"rate_limited"}'
                    self.send_response(429)
                    self.send_header("Retry-After", "0")
                else:
                    payload = b'{"id":"current","owner_id":"1001"}'
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = do_HEAD = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_RateLimitThenOkRecorder":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


class TargetScopeReadGateTests(unittest.TestCase):
    """1. GET/HEAD read gates enforce configured target scheme, host, port and base path."""

    def test_out_of_scope_get_and_head_are_refused_with_zero_transport_attempts(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-pr108-scope-"))
        spec = support.write_spec(folder, [
            ("GET", "/items/{id}", "getItem", "Get item"),
            ("GET", "/legacy/{id}", "legacyItem", "Legacy item"),
            ("HEAD", "/ping", None, "Ping status"),
        ])
        with support.LoopbackRecorder() as target_srv, support.LoopbackRecorder() as other_srv:
            base = target_srv.url + "/api/v1"
            auditor = APISentinelAuditor(
                str(spec),
                base,
                request_delay=0.0,
                identities_config=support.identities(["id"]),
                read_authorizations=["GET /legacy/{id}"],
                authorize_unverified_reads=True,
            )
            target_port = target_srv.server.server_address[1]
            out_of_scope = [
                ("GET", f"http://localhost:{target_port}/api/v1/items/1001"),
                ("GET", f"http://localhost:{target_port}/api/v1/legacy/1001"),
                ("GET", other_srv.url + "/api/v1/items/1001"),
                ("GET", other_srv.url + "/api/v1/legacy/1001"),
                ("HEAD", other_srv.url + "/api/v1/ping"),
                ("GET", target_srv.url + "/items/1001"),
                ("GET", target_srv.url + "/legacy/1001"),
                ("HEAD", target_srv.url + "/ping"),
                ("GET", target_srv.url + "/api/v10/legacy/1001"),
                ("GET", f"https://127.0.0.1:{target_port}/api/v1/legacy/1001"),
            ]
            for method, bad_url in out_of_scope:
                with self.subTest(entry="auditor", method=method, url=bad_url):
                    res = auditor._http_request(method, bad_url, identity_name="owner")
                    self.assertIsNotNone(res.refusal)
                    self.assertEqual("undocumented_read", res.refusal["safety_signal"])
                with self.subTest(entry="transport", method=method, url=bad_url):
                    direct = auditor._transport.send(method, bad_url, {})
                    self.assertIsNotNone(direct.refusal)
                    self.assertEqual("undocumented_read", direct.refusal["safety_signal"])

            self.assertEqual([], target_srv.requests)
            self.assertEqual([], other_srv.requests)
            self.assertEqual(0, auditor.stats["transport_attempts"])
            unverified = {
                item["endpoint"]: item["requests_attempted"]
                for item in auditor.read_authorization_record()["unverified_authorized"]
            }
            self.assertEqual(0, unverified["GET /legacy/{id}"])
            self.assertEqual(0, unverified["HEAD /ping"])

            # Positive control: in-scope requests under the configured base path still succeed.
            ok_get = auditor._http_request("GET", base + "/legacy/1001", identity_name="owner")
            ok_head = auditor._http_request("HEAD", base + "/ping", identity_name="owner")
            self.assertEqual((200, None), (ok_get.status, ok_get.refusal))
            self.assertEqual((200, None), (ok_head.status, ok_head.refusal))
            self.assertEqual([("GET", "/api/v1/legacy/1001"), ("HEAD", "/api/v1/ping")], target_srv.requests)
            self.assertEqual([], other_srv.requests)
            self.assertEqual(2, auditor.stats["transport_attempts"])


class AuthorizationAttemptAttributionTests(unittest.TestCase):
    """2. Per-operation attempt accounting matches route specificity and transport on_attempt."""

    def test_static_and_templated_routes_attribute_identically_in_either_spec_order(self) -> None:
        orders = [
            [
                ("GET", "/reports/{id}", "getReport", "Get report"),
                ("GET", "/reports/current", "currentReport", "Current report"),
                ("POST", "/search/{scope}", "searchScope", "Search scope"),
                ("POST", "/search/current", "currentSearch", "Current search"),
            ],
            [
                ("GET", "/reports/current", "currentReport", "Current report"),
                ("GET", "/reports/{id}", "getReport", "Get report"),
                ("POST", "/search/current", "currentSearch", "Current search"),
                ("POST", "/search/{scope}", "searchScope", "Search scope"),
            ],
        ]
        for idx, ops in enumerate(orders):
            with self.subTest(order=idx):
                folder = Path(tempfile.mkdtemp(prefix=f"gt-pr108-order-{idx}-"))
                spec = support.write_spec(folder, ops)
                with support.LoopbackRecorder() as server:
                    auditor = APISentinelAuditor(
                        str(spec),
                        server.url,
                        request_delay=0.0,
                        identities_config=support.identities(["id", "scope"]),
                        bola_config={
                            "POST /search/{scope}": {"read_only": True, "body": {"q": "x"}},
                            "POST /search/current": {"read_only": True, "body": {"q": "x"}},
                        },
                        read_authorizations=["GET /reports/current", "POST /search/current"],
                    )
                    r_get = auditor._http_request("GET", server.url + "/reports/current", identity_name="owner")
                    r_head = auditor._http_request("HEAD", server.url + "/reports/current", identity_name="owner")
                    r_id = auditor._http_request("GET", server.url + "/reports/1001", identity_name="owner")
                    r_post = auditor._http_request(
                        "POST", server.url + "/search/current", data={"q": "x"}, identity_name="owner"
                    )
                    for res in (r_get, r_head, r_id, r_post):
                        self.assertEqual((200, None), (res.status, res.refusal))
                    self.assertEqual(4, len(server.requests))
                    self.assertEqual(4, auditor.stats["transport_attempts"])
                    unverified = {
                        item["endpoint"]: item["requests_attempted"]
                        for item in auditor.read_authorization_record()["unverified_authorized"]
                    }
                    self.assertEqual(2, unverified["GET /reports/current"])
                    self.assertEqual(1, unverified["POST /search/current"])

    def test_header_preparation_failure_records_zero_attempts(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-pr108-hdrfail-"))
        spec = support.write_spec(folder, [
            ("GET", "/reports/current", "currentReport", "Current report"),
        ])
        with support.LoopbackRecorder() as server:
            auditor = APISentinelAuditor(
                str(spec),
                server.url,
                request_delay=0.0,
                identities_config=support.identities([]),
                read_authorizations=["GET /reports/current"],
            )
            with patch.object(auditor, "identity_headers", side_effect=RuntimeError("header prep boom")):
                res = auditor._http_request("GET", server.url + "/reports/current", identity_name="owner")
            self.assertEqual(0, res.status)
            self.assertIsNone(res.refusal)
            self.assertIn("RuntimeError", res.error or "")
            self.assertEqual([], server.requests)
            self.assertEqual(0, auditor.stats["transport_attempts"])
            unverified = {
                item["endpoint"]: item["requests_attempted"]
                for item in auditor.read_authorization_record()["unverified_authorized"]
            }
            self.assertEqual(0, unverified["GET /reports/current"])

    def test_rate_limit_429_retries_count_every_actual_transport_attempt(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-pr108-429-"))
        spec = support.write_spec(folder, [
            ("GET", "/reports/{id}", "getReport", "Get report"),
            ("GET", "/reports/current", "currentReport", "Current report"),
        ])
        with _RateLimitThenOkRecorder(failures=2) as server:
            auditor = APISentinelAuditor(
                str(spec),
                server.url,
                request_delay=0.0,
                identities_config=support.identities(["id"]),
                read_authorizations=["GET /reports/current"],
            )
            res = auditor._http_request("GET", server.url + "/reports/current", identity_name="owner")
            self.assertEqual((200, None), (res.status, res.refusal))
            self.assertEqual(3, len(server.requests))
            self.assertEqual(3, auditor.stats["transport_attempts"])
            self.assertEqual(2, auditor.stats["rate_limit_retries"])
            unverified = {
                item["endpoint"]: item["requests_attempted"]
                for item in auditor.read_authorization_record()["unverified_authorized"]
            }
            self.assertEqual(3, unverified["GET /reports/current"])


class DiffReadAuthorizationPolicyTests(unittest.TestCase):
    """3. granttrace diff detects effective read-authorization changes and missing legacy evidence."""

    def test_cli_blanket_or_explicit_read_authorization_marks_policy_changed(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-pr108-diff-"))
        spec = support.write_spec(folder, [
            ("GET", "/mystery/{id}", None, "Mystery item"),
            ("GET", "/safe/{id}", "getSafe", "Get safe item"),
            ("GET", "/danger/{id}/delete", "deleteDanger", "Delete danger item"),
        ])
        base_cfg = support.write_config(folder, spec)
        auth_cfg_path = folder / "config_authorized.json"
        auth_cfg_data = json.loads(base_cfg.read_text(encoding="utf-8"))
        auth_cfg_data["read_authorizations"] = ["GET /mystery/{id}"]
        auth_cfg_path.write_text(json.dumps(auth_cfg_data), encoding="utf-8")

        noop_cfg_path = folder / "config_noop_auth.json"
        noop_cfg_data = json.loads(base_cfg.read_text(encoding="utf-8"))
        # Authorizing an already-READ operation and a hard-refused operation changes no effective decision.
        noop_cfg_data["read_authorizations"] = ["GET /safe/{id}", "GET /danger/{id}/delete"]
        noop_cfg_path.write_text(json.dumps(noop_cfg_data), encoding="utf-8")

        key = secrets.token_hex(32)
        with support.LoopbackRecorder() as server, patch.dict(os.environ, {"GRANTTRACE_COMPARISON_KEY": key}):
            code_def, rep_def, err_def = support.scan(server, spec, base_cfg)
            self.assertEqual(0, code_def, err_def)
            hits_after_def = len(server.requests)
            self.assertGreater(hits_after_def, 0)
            self.assertEqual(0, server.hits("/mystery/"))

            code_blk, rep_blk, err_blk = support.scan(server, spec, base_cfg, "--authorize-unverified-reads")
            self.assertEqual(0, code_blk, err_blk)
            self.assertGreaterEqual(server.hits("/mystery/"), 3)

            code_exp, rep_exp, err_exp = support.scan(server, spec, auth_cfg_path)
            self.assertEqual(0, code_exp, err_exp)

            code_noop, rep_noop, err_noop = support.scan(server, spec, noop_cfg_path)
            self.assertEqual(0, code_noop, err_noop)

        diff_blk = compare_reports(rep_def, rep_blk)
        self.assertFalse(diff_blk["comparability"]["fully_comparable"])
        self.assertEqual(
            [{"operation": "GET /mystery/{id}", "reasons": ["policy_changed"]}],
            diff_blk["comparability"]["operation_changes"],
        )

        diff_exp = compare_reports(rep_def, rep_exp)
        self.assertFalse(diff_exp["comparability"]["fully_comparable"])
        self.assertEqual(
            [{"operation": "GET /mystery/{id}", "reasons": ["policy_changed"]}],
            diff_exp["comparability"]["operation_changes"],
        )

        # Switching from --authorize-unverified-reads to per-operation read_authorizations also changes source.
        diff_src = compare_reports(rep_blk, rep_exp)
        self.assertFalse(diff_src["comparability"]["fully_comparable"])
        self.assertEqual(
            [{"operation": "GET /mystery/{id}", "reasons": ["policy_changed"]}],
            diff_src["comparability"]["operation_changes"],
        )

        # Even without keyed contexts and with --assume-same-configuration, report evidence detects the change.
        unkeyed_def = copy.deepcopy(rep_def)
        unkeyed_blk = copy.deepcopy(rep_blk)
        unkeyed_def.pop("comparison_context", None)
        unkeyed_blk.pop("comparison_context", None)
        diff_unkeyed = compare_reports(
            unkeyed_def,
            unkeyed_blk,
            assume_same_identities=True,
            assume_same_configuration=True,
        )
        self.assertFalse(diff_unkeyed["comparability"]["fully_comparable"])
        self.assertEqual(
            [{"operation": "GET /mystery/{id}", "reasons": ["policy_changed"]}],
            diff_unkeyed["comparability"]["operation_changes"],
        )

        # Ineffective or redundant read_authorizations do not alter effective authorization: stays comparable.
        diff_noop = compare_reports(rep_def, rep_noop)
        self.assertTrue(diff_noop["comparability"]["fully_comparable"])
        self.assertEqual([], diff_noop["comparability"]["operation_changes"])

    def test_legacy_report_missing_read_authorization_evidence_is_surfaced(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-pr108-legacy-"))
        spec = support.write_spec(folder, [("GET", "/safe/{id}", "getSafe", "Get safe item")])
        cfg = support.write_config(folder, spec)
        key = secrets.token_hex(32)
        with support.LoopbackRecorder() as server, patch.dict(os.environ, {"GRANTTRACE_COMPARISON_KEY": key}):
            code, current, err = support.scan(server, spec, cfg)
            self.assertEqual(0, code, err)

        # 1. Earlier report without top-level read_authorization (e.g. 2.7.1 / pre-RC-3).
        legacy_no_ra = copy.deepcopy(current)
        legacy_no_ra.pop("read_authorization", None)
        legacy_no_ra.pop("comparison_context", None)
        legacy_no_ra["tool_version"] = "2.7.1"
        comp_assumed = compare_reports(
            legacy_no_ra,
            current,
            assume_same_identities=True,
            assume_same_configuration=True,
        )
        self.assertFalse(comp_assumed["comparability"]["fully_comparable"])
        self.assertIn("read_authorization_missing", comp_assumed["comparability"]["notes"])

        # Even if a current-version keyed report has its read_authorization stripped, diff surfaces it.
        stripped = copy.deepcopy(current)
        stripped.pop("read_authorization", None)
        comp_stripped = compare_reports(stripped, current)
        self.assertFalse(comp_stripped["comparability"]["fully_comparable"])
        self.assertIn("read_authorization_missing", comp_stripped["comparability"]["notes"])

        # 2. Earlier keyed report carrying version 2 context (without read authorization in policy hash).
        legacy_v2 = copy.deepcopy(current)
        legacy_v2.pop("read_authorization", None)
        legacy_v2["comparison_context"]["version"] = 2
        comp_v2 = compare_reports(legacy_v2, current)
        self.assertFalse(comp_v2["comparability"]["fully_comparable"])
        self.assertEqual("invalid", comp_v2["baseline"]["context"])
        self.assertIn("comparison_context_invalid", comp_v2["comparability"]["notes"])
        self.assertIn("configuration_unverified", comp_v2["comparability"]["blocking"])


class HardPathOverridesMetadataWriteSignalTests(unittest.TestCase):
    """4. Hard path write signals outrank metadata write signals across scaffold, validation and scan."""

    def test_dual_metadata_and_hard_path_write_signals_are_not_releasable_everywhere(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-pr108-hardpath-"))
        spec = support.write_spec(folder, [
            ("GET", "/users/{id}/delete", "deleteUser", "Delete user"),
            ("HEAD", "/sessions/revoke", "revokeSession", "Revoke session"),
            ("GET", "/orders/get-or-create", "createOrder", "Create order"),
            ("POST", "/users/{id}/purge", "purgeUser", "Purge user"),
            ("GET", "/gists/{id}/star", "starGist", "Star gist"),
        ])

        for method, path, op_id, summary in (
            ("GET", "/users/{id}/delete", "deleteUser", "Delete user"),
            ("HEAD", "/sessions/revoke", "revokeSession", "Revoke session"),
            ("GET", "/orders/get-or-create", "createOrder", "Create order"),
            ("POST", "/users/{id}/purge", "purgeUser", "Purge user"),
        ):
            ep = {"method": method, "path": path, "operation_id": op_id, "summary": summary}
            cls_res = scan_safety.classify_read_operation(ep)
            dec_res = scan_safety.read_decision(ep, authorized=True, blanket=True)
            self.assertEqual(("WRITE", True, False, "path"),
                             (cls_res["risk_class"], cls_res["hard"], cls_res["operator_clearable"],
                              cls_res["risk"]["safety_signal"]))
            self.assertFalse(dec_res["allowed"])
            self.assertTrue(dec_res["authorization_ineffective"])
            self.assertEqual("path", dec_res["risk"]["safety_signal"])

        # Control: clearable path homograph + homograph operationId stays operator_clearable with clearance.
        star_dec = scan_safety.read_decision(
            {"method": "GET", "path": "/gists/{id}/star", "operation_id": "starGist", "summary": "Star gist"},
            authorized=True,
        )
        self.assertTrue(star_dec["allowed"])
        self.assertEqual("/gists/{id}/star", star_dec["operator_clearance"])

        # --init-config scaffold agrees: hard path endpoints are in not_releasable, never pending.
        _, checklist = build_config_scaffold(str(spec))
        review = checklist["read_authorization_review"]
        pending_ops = {item["operation"] for item in review["pending"]}
        hard_map = {item["operation"]: item["reason"] for item in review["not_releasable"]}
        for hard_op in ("GET /users/{id}/delete", "HEAD /sessions/revoke", "GET /orders/get-or-create"):
            self.assertNotIn(hard_op, pending_ops)
            self.assertEqual("safety_signal=path", hard_map[hard_op])
        self.assertIn("GET /gists/{id}/star", pending_ops)

        # --validate-config agrees when operator tries to authorize them.
        cfg_data = {
            "identities": support.identities(["id"]),
            "bola": {"POST /users/{id}/purge": {"read_only": True, "body": {"x": 1}}},
            "read_authorizations": [
                "GET /users/{id}/delete",
                "HEAD /sessions/revoke",
                "GET /orders/get-or-create",
                "POST /users/{id}/purge",
                "GET /gists/{id}/star",
            ],
        }
        cfg_path = support.write_config(folder, spec, cfg_data)
        raw_spec = json.loads(spec.read_text(encoding="utf-8"))
        val_res = ConfigValidator.validate(cfg_data, raw_spec, spec_path=str(spec))
        self.assertEqual([], [issue for issue in val_res.issues if not issue.is_warning])
        warn_by_path = {issue.path: issue for issue in val_res.issues if issue.is_warning}
        for idx in range(4):
            self.assertIn(f"read_authorizations[{idx}]", warn_by_path)
            self.assertEqual("safety_signal=path", warn_by_path[f"read_authorizations[{idx}]"].actual)
        self.assertNotIn("read_authorizations[4]", warn_by_path)

        # --dry-run and live loopback scan agree: hard path operations stay disallowed, 0 requests sent to them.
        code_plan, plan, err_plan = support.dry_run(spec, cfg_path, "http://127.0.0.1:9")
        self.assertEqual(0, code_plan, err_plan)
        ra_ops = {item["endpoint"]: item for item in plan["read_authorization"]["operations"]}
        for hard_op in (
            "GET /users/{id}/delete",
            "HEAD /sessions/revoke",
            "GET /orders/get-or-create",
            "POST /users/{id}/purge",
        ):
            self.assertFalse(ra_ops[hard_op]["allowed"])
            self.assertTrue(ra_ops[hard_op].get("authorization_ineffective"))
            self.assertEqual("path", ra_ops[hard_op]["safety_signal"])
        self.assertTrue(ra_ops["GET /gists/{id}/star"]["allowed"])

        with support.LoopbackRecorder() as server:
            code_scan, rep_scan, err_scan = support.scan(server, spec, cfg_path)
            self.assertEqual(0, code_scan, err_scan)
            scan_ra = {item["endpoint"]: item for item in rep_scan["read_authorization"]["operations"]}
            self.assertEqual(ra_ops, scan_ra)
            for _, sent_path in server.requests:
                self.assertTrue(sent_path.startswith("/gists/"), sent_path)
            self.assertGreater(server.hits("/gists/"), 0)


if __name__ == "__main__":
    unittest.main()
