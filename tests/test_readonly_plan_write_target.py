"""Plan, validation and scan agree; write authorizations cannot be duplicated or redirected; the target's
own path and confusable identifiers are checked (T-7, T-8, T-9).

T-7  build_plan() refuses what the scan refuses: a declared read-only POST whose body asks for a
     write, and a HEAD operation whose metadata names a side effect, are marked safety_blocked with
     the scan's reason. --validate-config warns about every configured operation, and every filled
     value, that the read-only policy refuses (no request would be sent).
T-8  An authorized write cannot carry a query or body method override to another method; a
     WriteAuthorization cannot be copied, deep-copied or pickled; an attempt that fails after the
     authorization was used does not make it reusable.
T-9  A target whose last path segment names an action (it points at an action endpoint) is refused
     unless the operator opts in explicitly
     (allow_action_target_path / --allow-action-target-path); the transport refuses such a base
     path by default too. A GET/HEAD identifier that mixes ASCII with look-alike letters is read
     with the look-alikes folded, so rеfund (Cyrillic e) is refund.

Every dynamic test uses a 127.0.0.1 server started by the test.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import pickle
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import patch

from granttrace import cli as api_sentinel
import granttrace.scan_safety as scan_safety
from granttrace.auditor import APISentinelAuditor
from granttrace.scan_safety import concrete_path_risk, read_only_risk
from granttrace.transport import HttpTransport, WriteAuthorization

OK = {"200": {"description": "ok"}}
ID = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
KIND = {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}
IDENTITIES = {"owner": {"id": "1001", "token": "Bearer OWNER_TOK", "parameters": {"id": "1001"}},
              "visitor": {"id": "1002", "token": "Bearer VISITOR_TOK", "parameters": {"id": "1002"}},
              "anonymous": {}}


class _Recorder:
    def __init__(self) -> None:
        self.seen: List[Dict[str, Any]] = []
        lock = threading.Lock()
        seen = self.seen

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def _answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                with lock:
                    seen.append({"method": self.command, "path": self.path})
                auth = self.headers.get("Authorization") or ""
                status = 401 if not auth else (403 if "VISITOR" in auth and "1001" in self.path else 200)
                payload = json.dumps({"id": "1001", "owner_id": "1001"}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = do_POST = do_HEAD = do_PATCH = do_PUT = do_DELETE = _answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _spec() -> Dict[str, Any]:
    return {"openapi": "3.0.3", "info": {"title": "t7", "version": "1"},
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
            "security": [{"bearer": []}],
            "paths": {"/api/reports/search": {"post": {"operationId": "searchReports", "responses": OK}},
                      "/api/payments/{id}/refund": {"get": {"operationId": "refundPayment", "parameters": [ID],
                                                            "responses": OK},
                                                    "head": {"operationId": "headRefund", "parameters": [ID],
                                                             "responses": OK}},
                      "/api/payments/{id}": {"get": {"operationId": "getPayment", "parameters": [ID],
                                                     "responses": OK}},
                      "/api/reports/{kind}": {"get": {"operationId": "getReport", "summary": "Read one report",
                                                      "parameters": [KIND], "responses": OK}},
                      "/api/users/{id}": {"patch": {"operationId": "patchUser", "parameters": [ID],
                                                    "responses": OK}}}}


class _Folder(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.spec_path = self.folder / "openapi.json"
        self.spec_path.write_text(json.dumps(_spec()), encoding="utf-8")

    def cli(self, *arguments: str):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = api_sentinel.main(list(arguments))
        return code, out.getvalue(), err.getvalue()


class PlanAndValidationAgreeWithTheScanTests(_Folder):
    """T-7 (P1-05)."""

    def plan(self, **options: Any) -> Dict[str, Dict[str, Any]]:
        auditor = APISentinelAuditor(str(self.spec_path), "http://127.0.0.1:9", request_delay=0,
                                     identities_config=IDENTITIES, offline=True, **options)
        return {item["endpoint"]: item for item in auditor.build_plan()["operations"]}

    def test_a_read_only_post_body_that_writes_is_blocked_in_the_plan(self) -> None:
        plan = self.plan(bola_config={"POST /api/reports/search": {"read_only": True, "body": {"action": "delete"}}})
        entry = plan["POST /api/reports/search"]
        self.assertTrue(entry.get("safety_blocked"))
        self.assertEqual(entry.get("reason_category"), "safety_policy")
        self.assertEqual(entry.get("safety_signal"), "request_body")
        plan = self.plan(bola_config={"POST /api/reports/search": {"read_only": True,
                                                                   "identity_bodies": {"owner": {"q": "x"},
                                                                                       "visitor_self": {
                                                                                           "op": "remove"}}}})
        self.assertTrue(plan["POST /api/reports/search"].get("safety_blocked"))
        plan = self.plan(bola_config={"POST /api/reports/search": {"read_only": True, "body": {"q": "x"}}})
        self.assertFalse(plan["POST /api/reports/search"].get("safety_blocked"))

    def test_a_head_operation_that_names_a_side_effect_is_blocked_in_the_plan(self) -> None:
        entry = self.plan()["HEAD /api/payments/{id}/refund"]
        self.assertEqual(entry["check"], "UNSUPPORTED")
        self.assertTrue(entry.get("safety_blocked"))
        self.assertEqual(entry.get("safety_signal"), "path")
        self.assertIn("no request", entry.get("safety_reason", ""))

    def test_validate_config_warns_about_operations_the_policy_refuses(self) -> None:
        config = {"identities": IDENTITIES,
                  "bola": {"GET /api/payments/{id}/refund": {"resource_id_paths": ["id"]},
                           "GET /api/payments/{id}": {"resource_id_paths": ["id"]}},
                  "parameter_values": {"GET /api/reports/{kind}": {"owner": {"kind": "deleteall"},
                                                                   "visitor": {"kind": "summary"}}}}
        config_path = self.folder / "config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        code, out, err = self.cli("--spec", str(self.spec_path), "--config", str(config_path), "--validate-config")
        text = out + err
        self.assertEqual(code, 0, text)
        self.assertIn("GET /api/payments/{id}/refund", text)
        self.assertIn("parameter_values.GET /api/reports/{kind}.owner", text)
        self.assertNotIn("bola.GET /api/payments/{id}'", text)
        self.assertGreaterEqual(text.count("read-only policy"), 2)

    def test_dry_run_and_scan_give_the_same_reason(self) -> None:
        recorder = _Recorder()
        self.addCleanup(recorder.close)
        config = {"identities": IDENTITIES,
                  "bola": {"GET /api/payments/{id}/refund": {"resource_id_paths": ["id"]},
                           "GET /api/payments/{id}": {"resource_id_paths": ["id"]}},
                  "parameter_values": {"GET /api/reports/{kind}": {"owner": {"kind": "purgeall"},
                                                                   "visitor": {"kind": "purgeall"}}}}
        config_path = self.folder / "config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        plan_path, report_path = self.folder / "plan.json", self.folder / "report.json"
        code, _, err = self.cli("--spec", str(self.spec_path), "--config", str(config_path), "--dry-run",
                                "--export-json", str(plan_path))
        self.assertEqual(code, 0, err)
        code, _, err = self.cli("--spec", str(self.spec_path), "--config", str(config_path), "--target",
                                recorder.origin, "--delay", "0", "--workers", "1", "--export-json", str(report_path),
                                "--output", str(self.folder / "r.html"))
        self.assertEqual(code, 0, err)
        plan = {item["endpoint"]: item for item in json.loads(plan_path.read_text())["operations"]}
        report = json.loads(report_path.read_text())
        for key in ("GET /api/payments/{id}/refund", "GET /api/reports/{kind}"):
            with self.subTest(endpoint=key):
                self.assertTrue(plan[key].get("safety_blocked"))
                records = [record for record in report["results"] if record["endpoint"] == key]
                self.assertTrue(records)
                for record in records:
                    self.assertEqual(record["verdict"], "SKIPPED")
                    self.assertEqual(record["evidence"]["reason_category"], "safety_policy")
                    self.assertEqual(record["evidence"]["requests_attempted"], 0)
                    self.assertEqual(record["evidence"].get("safety_signal"), plan[key].get("safety_signal"))
        self.assertFalse([item for item in recorder.seen if "refund" in item["path"] or "purge" in item["path"]])


class WriteAuthorizationHardeningTests(unittest.TestCase):
    """T-8 (INFO-02, INFO-03)."""

    def setUp(self) -> None:
        self.recorder = _Recorder()
        self.addCleanup(self.recorder.close)
        self.transport = HttpTransport(request_delay=0, request_timeout=2, max_response_bytes=4096,
                                       insecure_ssl=False)

    def send(self, method: str, path: str, data: Any, authorization: WriteAuthorization):
        attempts: List[int] = []
        result = self.transport.send(method, self.recorder.origin + path, {}, data,
                                     on_attempt=lambda: attempts.append(1), write_authorization=authorization)
        return result, attempts

    def test_an_authorized_write_cannot_override_its_method(self) -> None:
        for path, data in (("/api/users/1001?_method=DELETE", {"a": 1}), ("/api/users/1001?_METHOD=put", {"a": 1}),
                           ("/api/users/1001", {"_method": "DELETE"}), ("/api/users/1001", {"x-http-method": "PUT"}),
                           ("/api/users/1001", {"wrapper": {"_method": "DELETE"}})):
            with self.subTest(path=path, data=data):
                authorization = WriteAuthorization("PATCH", self.recorder.origin + path)
                result, attempts = self.send("PATCH", path, data, authorization)
                self.assertEqual((result.status, attempts), (0, []))
                self.assertEqual(result.refusal["safety_signal"], "method_override")
                # A refused request does not use the authorization.
                self.assertTrue(authorization.allows("PATCH", self.recorder.origin + path))
        for path, data in (("/api/users/1001?_method=PATCH", {"a": 1}), ("/api/users/1001", {"method": "card"})):
            with self.subTest(allowed=path, data=data):
                authorization = WriteAuthorization("PATCH", self.recorder.origin + path)
                result, attempts = self.send("PATCH", path, data, authorization)
                self.assertIsNone(result.refusal)
                self.assertEqual(attempts, [1])

    def test_an_authorization_cannot_be_copied_or_serialized(self) -> None:
        authorization = WriteAuthorization("PATCH", "http://127.0.0.1:9/x")
        for operation in (copy.copy, copy.deepcopy, pickle.dumps):
            with self.subTest(operation=operation.__name__):
                with self.assertRaises(TypeError):
                    operation(authorization)
        self.assertTrue(authorization.allows("PATCH", "http://127.0.0.1:9/x"))

    def test_a_failed_attempt_uses_the_authorization(self) -> None:
        url = self.recorder.origin + "/api/users/1001"
        authorization = WriteAuthorization("PATCH", url)
        with patch.object(self.transport.opener, "open", side_effect=OSError("connection reset")):
            result = self.transport.send("PATCH", url, {}, {"a": 1}, write_authorization=authorization)
        self.assertEqual(result.status, 0)
        self.assertIsNone(result.refusal)
        self.assertFalse(authorization.allows("PATCH", url))
        again, attempts = self.send("PATCH", "/api/users/1001", {"a": 1}, authorization)
        self.assertEqual((again.status, attempts), (0, []))
        self.assertEqual(again.refusal["safety_signal"], "write_authorization")

    def test_many_threads_send_one_authorized_write_once(self) -> None:
        url = self.recorder.origin + "/api/users/1001"
        for _ in range(10):
            before = len(self.recorder.seen)
            authorization = WriteAuthorization("PATCH", url)
            barrier = threading.Barrier(32)
            results: List[Any] = []

            def worker() -> None:
                barrier.wait()
                results.append(self.transport.send("PATCH", url, {}, {"a": 1}, write_authorization=authorization))
            threads = [threading.Thread(target=worker) for _ in range(32)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(len(self.recorder.seen) - before, 1)
            self.assertEqual(sum(1 for result in results if result.refusal is None), 1)

    def test_the_auditor_write_gate_refuses_a_query_override(self) -> None:
        class StateAuthority(APISentinelAuditor):
            def _authoritative_patch_state(self, ep, mutation_url, readback):  # type: ignore[no-untyped-def]
                return {"role": "user"}

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        spec_path = Path(folder.name) / "openapi.json"
        spec_path.write_text(json.dumps(_spec()), encoding="utf-8")
        auditor = StateAuthority(str(spec_path), self.recorder.origin, request_delay=0, identities_config=IDENTITIES,
                                 allow_write_tests=True, write_allowlist=["PATCH /api/users/{id}"])
        before = len(self.recorder.seen)
        refused = auditor._http_request("PATCH", self.recorder.origin + "/api/users/1001?_method=DELETE",
                                        data={"a": 1}, identity_name="owner")
        self.assertEqual(refused.status, 0)
        self.assertEqual(len(self.recorder.seen), before)
        sent = auditor._http_request("PATCH", self.recorder.origin + "/api/users/1001", data={"a": 1},
                                     identity_name="owner")
        self.assertIsNone(sent.refusal)
        self.assertEqual(len(self.recorder.seen), before + 1)


class TargetPathAndConfusableTests(_Folder):
    """T-9 (P0-01 target prefix, P1-04 mixed scripts)."""

    def test_target_path_risk(self) -> None:
        for url in ("http://127.0.0.1:9/admin/impersonate", "http://127.0.0.1:9/api/cache/purge/",
                    "http://127.0.0.1:9/api/user-logout", "http://127.0.0.1:9/deleteall"):
            with self.subTest(url=url):
                risk = scan_safety.target_path_risk(url)
                self.assertIsNotNone(risk)
                assert risk is not None
                self.assertEqual(risk["safety_signal"], "target_path")
        # Service prefixes are not actions in any segment (/upload-gateway/api); a last segment that ends
        # with a service word is one as well.
        for url in ("http://127.0.0.1:9", "http://127.0.0.1:9/", "http://127.0.0.1:9/api/v1",
                    "http://127.0.0.1:9/refunds-service/api", "http://127.0.0.1:9/upload-gateway/api",
                    "http://127.0.0.1:9/deposit-gw/api", "http://127.0.0.1:9/upload-gateway"):
            with self.subTest(url=url):
                self.assertIsNone(scan_safety.target_path_risk(url))
        # Round four (RC-2): an earlier segment that names an action is refused like the last one.
        self.assertEqual("target_path", (scan_safety.target_path_risk("http://127.0.0.1:9/admin/impersonate/api")
                                         or {}).get("safety_signal"))

    def test_the_auditor_and_the_cli_refuse_an_action_target_unless_the_operator_opts_in(self) -> None:
        recorder = _Recorder()
        self.addCleanup(recorder.close)
        target = recorder.origin + "/admin/impersonate"
        with self.assertRaises(ValueError) as caught:
            APISentinelAuditor(str(self.spec_path), target, request_delay=0, identities_config=IDENTITIES)
        self.assertIn("target", str(caught.exception))
        allowed = APISentinelAuditor(str(self.spec_path), target, request_delay=0, identities_config=IDENTITIES,
                                     allow_action_target_path=True)
        self.assertEqual(allowed._http_request("GET", target + "/api/payments/1001", identity_name="owner").status,
                         200)
        config_path = self.folder / "config.json"
        config_path.write_text(json.dumps({"identities": IDENTITIES}), encoding="utf-8")
        before = len(recorder.seen)
        code, _, err = self.cli("--spec", str(self.spec_path), "--config", str(config_path), "--target", target,
                                "--delay", "0", "--output", str(self.folder / "r.html"))
        self.assertEqual(code, 2, err)
        self.assertIn("--allow-action-target-path", err)
        self.assertEqual(len(recorder.seen), before)
        code, _, err = self.cli("--spec", str(self.spec_path), "--config", str(config_path), "--target", target,
                                "--allow-action-target-path", "--delay", "0", "--output", str(self.folder / "r2.html"))
        self.assertEqual(code, 0, err)
        self.assertGreater(len(recorder.seen), before)

    def test_the_transport_refuses_an_action_base_path_by_default(self) -> None:
        recorder = _Recorder()
        self.addCleanup(recorder.close)
        base = recorder.origin + "/admin/impersonate"
        transport = HttpTransport(request_delay=0, request_timeout=2, max_response_bytes=4096, insecure_ssl=False,
                                  base_url=base)
        attempts: List[int] = []
        result = transport.send("GET", base + "/status", {}, on_attempt=lambda: attempts.append(1))
        self.assertEqual((result.status, attempts), (0, []))
        self.assertEqual(result.refusal["safety_signal"], "target_path")
        opted_in = HttpTransport(request_delay=0, request_timeout=2, max_response_bytes=4096, insecure_ssl=False,
                                 base_url=base, allow_action_base_path=True)
        self.assertIsNone(opted_in.send("GET", base + "/status", {}).refusal)

    def test_look_alike_letters_do_not_hide_an_action_from_get(self) -> None:
        for method in ("GET", "HEAD"):
            for endpoint in ({"path": "/api/payments/{id}/rеfund"}, {"operation_id": "rеfundPayment"},
                             {"path": "/api/auth/lоgout"}, {"path": "/api/items/dеlеte"},
                             {"operation_id": "рurgeCache"}):
                with self.subTest(method=method, endpoint=endpoint):
                    self.assertIsNotNone(read_only_risk({"method": method, "path": "/api/x", **endpoint}))
            for path in ("/api/payments/1/r%D0%B5fund", "/api/auth/l%D0%BEgout"):
                with self.subTest(method=method, concrete=path):
                    self.assertIsNotNone(concrete_path_risk(method, path))
        for path in ("/api/documents/доклад", "/api/menu/café",
                     "/api/naïve-search", "/api/rеports"):
            with self.subTest(read=path):
                self.assertIsNone(read_only_risk({"method": "GET", "path": path}))
                self.assertIsNone(concrete_path_risk("GET", path))


if __name__ == "__main__":
    unittest.main()
