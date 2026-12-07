"""Target prefixes and Unicode (R-4); the POST declaration outside the overridable policy methods (R-5).

R-4  The target's earlier path segments stay a prefix, but one that names an action, and a last
     segment that is a bare action homograph (an API Gateway stage named test), are reported as
     warnings by target_path_warnings(), the dry-run plan (target_warnings), --validate-config
     with --target and the scan's console output. They are warnings, not refusals. The last
     segment's action check is unchanged, and --allow-action-target-path relaxes nothing else.
     A path that NFKC normalization, or a separator look-alike, would route differently
     (fullwidth dots, ‥, ﹒, ∕ division slash, an encoded fullwidth solidus) is refused as
     ambiguous; so is a query string whose NFKC form asks for a write (upsert＝true). Text that
     NFKC only reshapes (fullwidth letters, accented letters, CJK) is read as before.
R-5  A POST is sent only to an operation declared read-only, whatever a subclass does with the
     overridable policy methods (_request_risk, _transport_request_risk, _post_declaration_risk):
     the auditor checks the declaration in its request path with methods a subclass cannot
     override, and gives the transport a fixed POST guard, so a subclass that calls
     _send_http_request directly is refused as well. This holds for the supported extension
     points; it is no defence against arbitrary code running in the same process.

Every dynamic test uses a 127.0.0.1 server started by the test.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

from granttrace import cli as api_sentinel
import granttrace.scan_safety as scan_safety
from granttrace.auditor import APISentinelAuditor
from granttrace.scan_safety import concrete_path_risk, read_path_risk
from granttrace.transport import HttpTransport

OK = {"200": {"description": "ok"}}
IDENTITIES = {"owner": {"id": "1001", "token": "Bearer OWNER_TOK", "parameters": {"id": "1001"}},
              "visitor": {"id": "1002", "token": "Bearer VISITOR_TOK", "parameters": {"id": "1002"}},
              "anonymous": {}}
ID = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}


class _Recorder:
    def __init__(self) -> None:
        self.seen: List[Dict[str, str]] = []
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
                payload = json.dumps({"id": "1001", "owner_id": "1001"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = do_HEAD = do_POST = do_PATCH = do_DELETE = _answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _spec_file(folder: Path) -> Path:
    spec = {"openapi": "3.0.3", "info": {"title": "r4r5", "version": "1"},
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
            "security": [{"bearer": []}],
            "paths": {"/api/reports/search": {"post": {"operationId": "searchReports", "responses": OK}},
                      "/api/orders/{id}": {"post": {"operationId": "searchOrders", "parameters": [ID],
                                                    "responses": OK},
                                           "get": {"operationId": "getOrder", "parameters": [ID], "responses": OK}}}}
    path = folder / "openapi.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


class TargetWarningTests(unittest.TestCase):
    # Round four (RC-2) reverses R-4 b: an earlier action segment is refused like the last one, not
    # warned about. A bare action homograph (an API Gateway stage named test) is still only a warning.
    def test_earlier_action_segments_are_refused_and_bare_homograph_stages_are_warned_about(self) -> None:
        target = "http://127.0.0.1:9/admin/impersonate/api"
        self.assertEqual(scan_safety.target_path_warnings(target), [])
        self.assertEqual(scan_safety.target_path_action_segments(target), [2])
        self.assertEqual(scan_safety.target_path_warnings("https://abc.example.com/test")[0]["safety_signal"],
                         "target_path_homograph")
        for clean in ("http://127.0.0.1:9", "http://127.0.0.1:9/api/v1", "http://127.0.0.1:9/upload-gateway/api"):
            with self.subTest(target=clean):
                self.assertEqual(scan_safety.target_path_warnings(clean), [])
                self.assertEqual(scan_safety.target_path_action_segments(clean), [])
        # The texts are fixed; no segment is echoed.
        for record in [*scan_safety.target_path_warnings("https://abc.example.com/test"),
                       scan_safety.target_path_risk(target)]:
            self.assertNotIn("impersonate", json.dumps(record))

    def test_earlier_segments_are_refusals_and_the_last_segment_check_is_unchanged(self) -> None:
        self.assertEqual("target_path",
                         (scan_safety.target_path_risk("http://127.0.0.1:9/admin/impersonate/api") or {})
                         .get("safety_signal"))
        self.assertIsNone(scan_safety.target_path_risk("https://abc.example.com/test"))
        self.assertIsNotNone(scan_safety.target_path_risk("http://127.0.0.1:9/admin/impersonate"))

    def test_the_plan_and_validation_report_the_refusal_and_the_warnings(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        spec_path = _spec_file(Path(folder.name))
        with self.assertRaises(ValueError):
            APISentinelAuditor(str(spec_path), "http://127.0.0.1:9/admin/purge/api", request_delay=0,
                               identities_config=IDENTITIES, offline=True)
        authorized = APISentinelAuditor(str(spec_path), "http://127.0.0.1:9/admin/purge/api", request_delay=0,
                                        identities_config=IDENTITIES, offline=True,
                                        allow_action_target_path="/admin/purge/api").build_plan()
        self.assertEqual(([2], "exact_path"), (authorized["target_path_authorization"]["action_segments"],
                                               authorized["target_path_authorization"]["scope"]))
        self.assertNotIn("target_warnings", authorized)
        stage = APISentinelAuditor(str(spec_path), "http://127.0.0.1:9/test/api", request_delay=0,
                                   identities_config=IDENTITIES, offline=True).build_plan()
        self.assertEqual([warning["safety_signal"] for warning in stage["target_warnings"]], ["target_path_homograph"])
        clean = APISentinelAuditor(str(spec_path), "http://127.0.0.1:9/api", request_delay=0,
                                   identities_config=IDENTITIES, offline=True)
        plan = clean.build_plan()
        self.assertNotIn("target_warnings", plan)  # an ordinary target keeps the plan's shape
        self.assertNotIn("target_path_authorization", plan)
        config_path = Path(folder.name) / "config.json"
        config_path.write_text(json.dumps({"identities": IDENTITIES}), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = api_sentinel.main(["--spec", str(spec_path), "--config", str(config_path), "--validate-config",
                                      "--target", "http://127.0.0.1:9/admin/purge/api"])
        text = out.getvalue() + err.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn("the scan refuses this target", text)
        self.assertIn("safety_signal=target_path", text)
        self.assertNotIn("target_path_prefix", text)
        self.assertNotIn("purge", text.replace("/admin/purge/api", ""))

    def test_the_opt_in_relaxes_the_target_check_only(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        spec_path = _spec_file(Path(folder.name))
        target = "http://127.0.0.1:9/admin/impersonate"
        auditor = APISentinelAuditor(str(spec_path), target, request_delay=0, identities_config=IDENTITIES,
                                     offline=True, allow_action_target_path=True)
        self.assertIsNotNone(auditor._request_risk("GET", target + "/api/logout"))
        self.assertIsNotNone(auditor._request_risk("GET", target + "/api/accounts/1/close"))
        self.assertIsNotNone(auditor._request_risk("POST", target + "/api/orders/1"))  # not declared read-only
        self.assertIsNotNone(auditor._request_risk("PATCH", target + "/api/orders/1"))
        self.assertIsNone(auditor._request_risk("GET", target + "/api/orders/1"))
        transport = HttpTransport(request_delay=0, request_timeout=1, max_response_bytes=1024, insecure_ssl=False,
                                  base_url=target, allow_action_base_path=True)
        self.assertIsNotNone(transport.read_policy_decision("GET", target + "/logout"))
        self.assertIsNotNone(transport.read_policy_decision("GET", target + "/x?_method=DELETE"))
        result = transport.send("GET", target + "/x", {}, data={"a": 1})
        self.assertIsNotNone(result.refusal)
        result = transport.send("PATCH", target + "/x", {}, data={"a": 1})
        self.assertIsNotNone(result.refusal)
        result = transport.send("GET", target + "/x", {"X-HTTP-Method-Override": "DELETE"})
        self.assertIsNotNone(result.refusal)


class UnicodeAmbiguityTests(unittest.TestCase):
    AMBIGUOUS = ("/api/users/．．/admin", "/api/‥/admin", "/api/﹒﹒/x", "/api/x∕y",
                 "/api/a%EF%BC%8F..%EF%BC%8Fadmin", "/api/x⁄y", "/api/x＼y", "/api/．/x",
                 "/api/x？q=1", "/api/x＃frag")

    def test_paths_that_normalization_would_route_differently_are_refused(self) -> None:
        for path in self.AMBIGUOUS:
            with self.subTest(path=path):
                risk = read_path_risk("http://127.0.0.1:9" + path)
                self.assertIsNotNone(risk)
                assert risk is not None
                self.assertEqual(risk["safety_signal"], "path_ambiguity")
                transport = HttpTransport(request_delay=0, request_timeout=1, max_response_bytes=1024,
                                          insecure_ssl=False)
                self.assertIsNotNone(transport.read_policy_decision("GET", "http://127.0.0.1:9" + path))

    def test_a_query_whose_normal_form_asks_for_a_write_is_refused(self) -> None:
        for query in ("upsert＝true", "q=a＆upsert＝true", "＿method=DELETE"):
            with self.subTest(query=query):
                self.assertIsNotNone(read_path_risk("http://127.0.0.1:9/api/items/1?" + query))
        self.assertIsNone(read_path_risk("http://127.0.0.1:9/api/search?q=２＋２＝４"))

    def test_text_that_normalization_only_reshapes_is_read_as_before(self) -> None:
        for path in ("/api/records/汉 字", "/api/x/café", "/api/x/ｒｅｐｏｒｔ"):
            with self.subTest(path=path):
                self.assertIsNone(read_path_risk("http://127.0.0.1:9" + path))
                self.assertIsNone(concrete_path_risk("GET", path))
        for path in ("/api/ｒеfund", "/api/accounts/1/ｃｌｏｓｅ", "/api/\U0001d42b\U0001d41e\U0001d41f\U0001d42e\U0001d427\U0001d41d"):
            with self.subTest(refused=path):
                self.assertIsNotNone(concrete_path_risk("GET", path))

    def test_an_ambiguous_target_refuses_every_request(self) -> None:
        transport = HttpTransport(request_delay=0, request_timeout=1, max_response_bytes=1024, insecure_ssl=False,
                                  base_url="http://127.0.0.1:9/api/．．")
        self.assertIsNotNone(transport.read_policy_decision("GET", "http://127.0.0.1:9/api/．．/orders/1"))


class PostDeclarationGateTests(unittest.TestCase):
    """R-5 (INFO-04)."""

    def setUp(self) -> None:
        self.recorder = _Recorder()
        self.addCleanup(self.recorder.close)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.spec_path = _spec_file(Path(folder.name))

    def auditor(self, cls: Any = APISentinelAuditor) -> APISentinelAuditor:
        return cls(str(self.spec_path), self.recorder.origin, request_delay=0, identities_config=IDENTITIES,
                   bola_config={"POST /api/reports/search": {"read_only": True, "body": {"q": "x"}}})

    def posts(self) -> List[str]:
        return [item["path"] for item in self.recorder.seen if item["method"] == "POST"]

    def test_overriding_the_policy_methods_does_not_open_an_undeclared_post(self) -> None:
        class Lax(APISentinelAuditor):
            def _request_risk(self, method: str, url: str) -> Any:
                return None

            def _transport_request_risk(self, method: str, url: str) -> Any:
                return None

            def _post_declaration_risk(self, url: str) -> Any:
                return None

        lax = self.auditor(Lax)
        result = lax._http_request("POST", self.recorder.origin + "/api/orders/1001", data={"q": 1},
                                   identity_name="owner")
        self.assertIsNotNone(result.refusal)
        self.assertEqual(result.refusal["safety_signal"], "post_read_only_declaration")
        self.assertEqual(self.posts(), [])
        # A declared read-only POST is still sent, by the same subclass.
        result = lax._http_request("POST", self.recorder.origin + "/api/reports/search", data={"q": "x"},
                                   identity_name="owner")
        self.assertIsNone(result.refusal)
        self.assertEqual(self.posts(), ["/api/reports/search"])

    def test_a_subclass_that_calls_the_transport_directly_is_refused_by_the_transport(self) -> None:
        class Direct(APISentinelAuditor):
            def _http_request(self, method: str, url: str, data: Any = None, identity_name: str = "anonymous",
                              content_type: str = "application/json", headers: Any = None) -> Any:
                return self._send_http_request(method, url, data, identity_name, content_type, headers)

            def _request_risk(self, method: str, url: str) -> Any:
                return None

            def _transport_request_risk(self, method: str, url: str) -> Any:
                return None

        direct = self.auditor(Direct)
        result = direct._http_request("POST", self.recorder.origin + "/api/orders/1001", data={"q": 1},
                                      identity_name="owner")
        self.assertIsNotNone(result.refusal)
        self.assertEqual(result.refusal["policy_layer"], "transport_guard")
        self.assertEqual(self.posts(), [])
        result = direct._http_request("POST", self.recorder.origin + "/api/reports/search", data={"q": "x"},
                                      identity_name="owner")
        self.assertIsNone(result.refusal)

    def test_a_subclass_that_adds_refusals_keeps_working(self) -> None:
        class Strict(APISentinelAuditor):
            def _request_risk(self, method: str, url: str) -> Any:
                if url.endswith("/search"):
                    return {"safety_reason": "operator policy", "safety_signal": "custom"}
                return super()._request_risk(method, url)

        strict = self.auditor(Strict)
        result = strict._http_request("POST", self.recorder.origin + "/api/reports/search", data={"q": "x"},
                                      identity_name="owner")
        self.assertIsNotNone(result.refusal)
        self.assertEqual(self.posts(), [])

    def test_the_transport_post_guard_fails_closed(self) -> None:
        def refuse(method: str, url: str) -> Any:
            return {"safety_reason": "not declared", "safety_signal": "post_read_only_declaration"}

        def broken(method: str, url: str) -> Any:
            raise RuntimeError("boom")

        for guard in (refuse, broken, lambda method, url: {"no": "reason"}):
            with self.subTest(guard=guard):
                transport = HttpTransport(request_delay=0, request_timeout=1, max_response_bytes=1024,
                                          insecure_ssl=False, post_guard=guard)
                result = transport.send("POST", self.recorder.origin + "/api/reports/search", {}, data={"q": "x"})
                self.assertIsNotNone(result.refusal)
                result = transport.send("GET", self.recorder.origin + "/api/orders/1001", {})
                self.assertIsNone(result.refusal)
        self.assertEqual(self.posts(), [])


if __name__ == "__main__":
    unittest.main()
