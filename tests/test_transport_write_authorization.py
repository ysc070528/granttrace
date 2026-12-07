"""Bodies on reads, writes at the transport, and one boundary for the CLI and the Python API.

IND-07  ``HttpTransport`` checked a request body only for POST. A GET or HEAD body passed to it
        directly (``{"_method": "DELETE"}``, an ``action`` or a GraphQL mutation) was sent
        unchecked, as was a GET that announced a body with ``Transfer-Encoding``.
IND-08  ``HttpTransport`` sent any valid PATCH, PUT, DELETE or other method passed to it
        directly, and ``APISentinelAuditor._http_request`` did the same for an auditor built
        with write tests disabled: the Python API could write where the CLI never would.
API-01  ``APISentinelAuditor._http_request`` sent a POST to any URL whose path had no action
        word, although the CLI sends POST only to operations declared ``read_only: true``.

Contract pinned here:

* A GET or HEAD request never carries a body or body framing headers; it is refused before
  any connection, at the transport (``transport_request``) and in the auditor (``auditor``).
* The transport sends GET, HEAD and POST under the read-only rules. Every other valid method
  needs an explicit ``WriteAuthorization`` for exactly that method and URL; an authorization
  is used once, never relaxes another rule, and cannot name a read method.
* The auditor issues an authorization only under the gates the CLI uses for writes: write
  tests enabled, a URL below the target that routes to an allowlisted PATCH or PUT operation,
  and independent state authority. It sends a POST only to an operation declared read-only
  whose metadata passes the read-only checks.

Every dynamic check talks only to a loopback server on 127.0.0.1 started by the test.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import tempfile
import threading
import unittest
import unittest.mock
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from granttrace.auditor import APISentinelAuditor
from granttrace.models import HTTPResult
from granttrace.scan_safety import InvalidHttpMethod
from granttrace.transport import HttpTransport, WriteAuthorization

CONCLUSIVE_NEGATIVE = {"SECURE", "PUBLIC", "AUTHORIZED"}
NON_READ_METHODS = ("PATCH", "PUT", "DELETE", "OPTIONS", "TRACE", "PROPFIND", "MKCOL", "PURGE", "LOCK", "X-CUSTOM")


class _Recorder:
    """Records every request a 127.0.0.1 server parses, with its method, path and body."""

    def __init__(self) -> None:
        self.requests: List[Dict[str, Any]] = []
        self.lock = threading.Lock()
        self.document: Dict[str, Any] = {"id": "1001", "role": "user", "secret": "s-1001"}
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                with recorder.lock:
                    recorder.requests.append({"method": self.command, "path": self.path, "body": body})
                    if self.command in ("PATCH", "PUT") and body:
                        recorder.document.update(json.loads(body))
                    document = dict(recorder.document)
                data = b"" if self.command == "HEAD" else json.dumps(document).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if data:
                    self.wfile.write(data)

        for method in ("GET", "HEAD", "POST") + NON_READ_METHODS:
            setattr(Handler, "do_" + method.replace("-", "_"), Handler.answer)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def take(self) -> List[Dict[str, Any]]:
        with self.lock:
            taken = list(self.requests)
            self.requests.clear()
        return taken

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _transport(**overrides: Any) -> HttpTransport:
    settings: Dict[str, Any] = {"request_delay": 0.0, "request_timeout": 3.0, "max_response_bytes": 4096,
                                "insecure_ssl": False}
    settings.update(overrides)
    return HttpTransport(**settings)


class _LoopbackCase(unittest.TestCase):
    recorder: _Recorder

    @classmethod
    def setUpClass(cls) -> None:
        cls.recorder = _Recorder()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.recorder.close()

    def setUp(self) -> None:
        self.recorder.take()

    def assert_refused(self, result: HTTPResult, attempts: List[int], signal: str, layer: str) -> None:
        self.assertEqual(result.status, 0)
        self.assertEqual(attempts, [])
        self.assertEqual(self.recorder.take(), [], "a refused request reached the server")
        self.assertIsNotNone(result.refusal)
        assert result.refusal is not None
        self.assertEqual(result.refusal["safety_signal"], signal)
        self.assertEqual(result.refusal["policy_layer"], layer)
        self.assertEqual(result.error, result.refusal["safety_reason"])
        self.assertTrue(result.refusal["safety_reason"].endswith("no request was sent"))


# ---------------------------------------------------------------------------
# IND-07: a GET or HEAD request never carries a body
# ---------------------------------------------------------------------------

class ReadRequestBodyTests(_LoopbackCase):
    BODIES: Tuple[Any, ...] = ({"_method": "DELETE"}, {"query": "mutation { deleteAll { id } }"},
                               {"action": "delete"}, {"q": "x"}, [], {}, "", 0, False)

    def test_the_transport_refuses_every_get_or_head_body(self) -> None:
        transport = _transport()
        for method in ("GET", "HEAD", "get"):
            for body in self.BODIES:
                with self.subTest(method=method, body=body):
                    attempts: List[int] = []
                    result = transport.send(method, self.recorder.origin + "/users/1001", {}, body,
                                            on_attempt=lambda: attempts.append(1))
                    self.assert_refused(result, attempts, "request_body", "transport_request")

    def test_body_framing_headers_on_a_read_are_refused(self) -> None:
        transport = _transport()
        for method in ("GET", "HEAD"):
            for headers in ({"Transfer-Encoding": "chunked"}, {"transfer-encoding": "identity"},
                            {"Content-Length": "5"}, {"content-length": " 12 "}, {"Content-Length": "x"}):
                with self.subTest(method=method, headers=headers):
                    attempts: List[int] = []
                    result = transport.send(method, self.recorder.origin + "/users/1001", headers,
                                            on_attempt=lambda: attempts.append(1))
                    self.assert_refused(result, attempts, "request_body", "transport_request")
        # An explicit empty length announces no body.
        self.assertEqual(transport.send("GET", self.recorder.origin + "/users/1001", {"Content-Length": "0"}).status,
                         200)
        self.assertEqual(len(self.recorder.take()), 1)

    def test_a_prebuilt_request_is_decided_on_its_body(self) -> None:
        transport = _transport()
        for method in ("GET", "HEAD"):
            for data in (b"{}", b"", b'{"_method": "DELETE"}', b"not json"):
                with self.subTest(method=method, data=data):
                    request = urllib.request.Request(self.recorder.origin + "/users/1001", data=data, method=method)
                    decision = transport.request_decision(request)
                    self.assertIsNotNone(decision)
                    assert decision is not None
                    self.assertEqual(decision["safety_signal"], "request_body")
                    self.assertEqual(decision["policy_layer"], "transport_request")

    def test_the_auditor_refuses_a_read_body_before_the_transport(self) -> None:
        auditor = _auditor(self.recorder.origin)
        for method in ("GET", "HEAD"):
            for body in ({"_method": "DELETE"}, {"q": "x"}, ""):
                with self.subTest(method=method, body=body):
                    result = auditor._http_request(method, self.recorder.origin + "/users/1001", data=body,
                                                   identity_name="owner")
                    self.assert_refused(result, [], "request_body", "auditor")
                    self.assertEqual(auditor.stats["transport_attempts"], 0)

    def test_reads_without_a_body_and_post_bodies_keep_their_rules(self) -> None:
        transport = _transport()
        self.assertEqual(transport.send("GET", self.recorder.origin + "/users/1001", {}).status, 200)
        self.assertEqual(transport.send("HEAD", self.recorder.origin + "/users/1001", {}, None).status, 200)
        self.assertEqual(transport.send("POST", self.recorder.origin + "/users/search", {}, {"q": "x"}).status, 200)
        self.assertEqual([item["method"] for item in self.recorder.take()], ["GET", "HEAD", "POST"])
        attempts: List[int] = []
        refused = transport.send("POST", self.recorder.origin + "/users/search", {}, {"_method": "DELETE"},
                                 on_attempt=lambda: attempts.append(1))
        self.assert_refused(refused, attempts, "request_body", "transport_request")


# ---------------------------------------------------------------------------
# IND-08: the transport sends a non-read method only with an explicit authorization
# ---------------------------------------------------------------------------

class TransportWriteAuthorizationTests(_LoopbackCase):
    def url(self, path: str = "/users/1001") -> str:
        return self.recorder.origin + path

    def test_non_read_methods_are_refused_without_an_authorization(self) -> None:
        transport = _transport(base_url=self.recorder.origin)
        for method in NON_READ_METHODS + ("patch", "Delete"):
            with self.subTest(method=method):
                attempts: List[int] = []
                data = {"role": "admin"} if method.upper() in ("PATCH", "PUT") else None
                result = transport.send(method, self.url(), {}, data, on_attempt=lambda: attempts.append(1))
                self.assert_refused(result, attempts, "write_authorization", "transport_base")
                request = urllib.request.Request(self.url(), method=method.upper())
                decision = transport.request_decision(request)
                self.assertIsNotNone(decision)
                assert decision is not None
                self.assertEqual(decision["safety_signal"], "write_authorization")

    def test_a_matching_authorization_sends_once(self) -> None:
        transport = _transport()
        for method in ("PATCH", "PUT", "DELETE"):
            with self.subTest(method=method):
                authorization = WriteAuthorization(method.lower(), self.url())
                self.assertEqual(authorization.method, method)
                self.assertEqual(authorization.url, self.url())
                data = {"role": "user"} if method != "DELETE" else None
                sent = transport.send(method, self.url(), {}, data, write_authorization=authorization)
                self.assertEqual(sent.status, 200)
                self.assertIsNone(sent.refusal)
                self.assertEqual([(item["method"], item["path"]) for item in self.recorder.take()],
                                 [(method, "/users/1001")])
                attempts: List[int] = []
                again = transport.send(method, self.url(), {}, data, write_authorization=authorization,
                                       on_attempt=lambda: attempts.append(1))
                self.assert_refused(again, attempts, "write_authorization", "transport_base")

    def test_an_authorization_is_bound_to_its_method_and_url(self) -> None:
        transport = _transport()
        for method, url, granted_method, granted_url in (
                ("PUT", self.url(), "PATCH", self.url()),
                ("PATCH", self.url("/users/1002"), "PATCH", self.url()),
                ("PATCH", self.url() + "?role=admin", "PATCH", self.url()),
                ("PATCH", self.url().replace("127.0.0.1", "localhost"), "PATCH", self.url()),
                ("DELETE", self.url(), "PATCH", self.url()),
                ("GET", self.url(), "PATCH", self.url()),
                ("POST", self.url("/users/search"), "PATCH", self.url("/users/search"))):
            with self.subTest(method=method, url=url, granted=(granted_method, granted_url)):
                attempts: List[int] = []
                authorization = WriteAuthorization(granted_method, granted_url)
                result = transport.send(method, url, {}, {"role": "x"} if method in ("PATCH", "PUT", "POST") else None,
                                        write_authorization=authorization, on_attempt=lambda: attempts.append(1))
                self.assert_refused(result, attempts, "write_authorization", "transport_base")

    def test_only_an_authorization_object_authorizes(self) -> None:
        transport = _transport()
        for value in (True, "PATCH", {"method": "PATCH", "url": self.url()}, ("PATCH", self.url()), object()):
            with self.subTest(value=value):
                attempts: List[int] = []
                result = transport.send("PATCH", self.url(), {}, {"role": "x"},
                                        write_authorization=value,  # type: ignore[arg-type]
                                        on_attempt=lambda: attempts.append(1))
                self.assert_refused(result, attempts, "write_authorization", "transport_base")

    def test_an_authorization_cannot_name_a_read_method_or_an_invalid_one(self) -> None:
        for method in ("GET", "head", "POST"):
            with self.subTest(method=method), self.assertRaises(ValueError):
                WriteAuthorization(method, self.url())
        for method in ("PATCH ", "", "PA TCH", None, 7):
            with self.subTest(method=method), self.assertRaises(ValueError):
                WriteAuthorization(method, self.url())  # type: ignore[arg-type]
        self.assertTrue(issubclass(InvalidHttpMethod, ValueError))
        for url in ("", None, b"http://127.0.0.1/x", 12):
            with self.subTest(url=url), self.assertRaises(ValueError):
                WriteAuthorization("PATCH", url)  # type: ignore[arg-type]
        self.assertNotIn("1001", repr(WriteAuthorization("PATCH", self.url())))

    def test_an_authorization_never_relaxes_another_rule(self) -> None:
        transport = _transport(request_guard=lambda m, u: ({"safety_reason": "Locked; no request was sent"}
                                                          if "/locked" in u else None))
        cases = (("PATCH", self.url(), {"X-HTTP-Method-Override": "DELETE"}, "method_override_header",
                  "transport_request"),
                 ("PATCH", self.url("/locked/1"), {}, "unspecified", "transport_guard"))
        for method, url, headers, signal, layer in cases:
            with self.subTest(url=url, headers=headers):
                attempts: List[int] = []
                result = transport.send(method, url, headers, {"role": "x"},
                                        write_authorization=WriteAuthorization(method, url),
                                        on_attempt=lambda: attempts.append(1))
                self.assert_refused(result, attempts, signal, layer)

    def test_a_refused_request_does_not_use_up_its_authorization(self) -> None:
        transport = _transport()
        authorization = WriteAuthorization("PATCH", self.url())
        refused = transport.send("PATCH", self.url(), {"X-HTTP-Method-Override": "DELETE"}, {"role": "x"},
                                 write_authorization=authorization)
        self.assertEqual(refused.status, 0)
        sent = transport.send("PATCH", self.url(), {}, {"role": "user"}, write_authorization=authorization)
        self.assertEqual(sent.status, 200)
        self.assertEqual(len(self.recorder.take()), 1)

    def test_concurrent_use_of_one_authorization_sends_once(self) -> None:
        transport = _transport()
        authorization = WriteAuthorization("PATCH", self.url())
        results: List[int] = []
        lock = threading.Lock()

        def worker() -> None:
            status = transport.send("PATCH", self.url(), {}, {"role": "user"},
                                    write_authorization=authorization).status
            with lock:
                results.append(status)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(sorted(results), [0] * 7 + [200])
        self.assertEqual(len(self.recorder.take()), 1)


# ---------------------------------------------------------------------------
# The Python API keeps the CLI's boundary
# ---------------------------------------------------------------------------

ID = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
SPEC: Dict[str, Any] = {
    "openapi": "3.0.3", "info": {"title": "write boundary", "version": "1"},
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "security": [{"bearer": []}],
    "paths": {
        "/users/{id}": {
            "get": {"operationId": "getUser", "parameters": [ID], "responses": {"200": {"description": "ok"}}},
            "patch": {"operationId": "updateUser", "parameters": [ID],
                      "requestBody": {"content": {"application/json": {"schema": {
                          "type": "object", "properties": {"role": {"type": "string", "enum": ["user", "admin"],
                                                                     "readOnly": True}}}}}},
                      "responses": {"200": {"description": "ok"}}},
        },
        "/users/search": {"post": {"operationId": "searchUsers", "summary": "Search users",
                                   "responses": {"200": {"description": "ok"}}}},
        "/users/lookup": {"post": {"operationId": "lookupUsers", "summary": "Look up users",
                                   "responses": {"200": {"description": "ok"}}}},
        "/users/import": {"post": {"operationId": "importUsers", "responses": {"200": {"description": "ok"}}}},
    },
}
IDENTITIES = {"owner": {"id": "1001", "token": "Bearer OWNER_TOK", "parameters": {"id": "1001"}},
              "visitor": {"id": "1002", "token": "Bearer VISITOR_TOK", "parameters": {"id": "1002"}},
              "anonymous": {}}
_FOLDER = tempfile.TemporaryDirectory(prefix="granttrace-write-boundary-")
_SPEC_PATH = Path(_FOLDER.name) / "openapi.json"
_SPEC_PATH.write_text(json.dumps(SPEC), encoding="utf-8")


class _StateAuthorityAuditor(APISentinelAuditor):
    """An auditor with independent state authority, as only the built-in demo has outside tests."""

    def _authoritative_patch_state(self, ep: Dict[str, Any], mutation_url: str,
                                   readback: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return {"id": "1002", "role": "user"}


def _auditor(origin: str, cls: type = APISentinelAuditor, **options: Any) -> APISentinelAuditor:
    return cls(str(_SPEC_PATH), origin, request_delay=0, max_workers=1,
               identities_config=copy.deepcopy(IDENTITIES), **options)


class PythonApiWriteBoundaryTests(_LoopbackCase):
    def send(self, auditor: APISentinelAuditor, method: str, path: str, data: Any = None) -> HTTPResult:
        return auditor._http_request(method, self.recorder.origin + path, data=data, identity_name="visitor")

    def test_a_default_auditor_never_writes(self) -> None:
        auditor = _auditor(self.recorder.origin)
        for method in NON_READ_METHODS:
            with self.subTest(method=method):
                result = self.send(auditor, method, "/users/1002", {"role": "admin"} if method in ("PATCH", "PUT")
                                   else None)
                self.assert_refused(result, [], "write_authorization", "auditor")
        self.assertEqual(auditor.stats["transport_attempts"], 0)
        self.assertEqual(auditor.stats["http_requests_sent"], 0)

    def test_each_write_gate_is_required(self) -> None:
        allowlist = ["PATCH /users/{id}"]
        for name, cls, options in (
                ("write tests disabled", _StateAuthorityAuditor, {"write_allowlist": allowlist}),
                ("not allowlisted", _StateAuthorityAuditor, {"allow_write_tests": True}),
                ("no state authority", APISentinelAuditor, {"allow_write_tests": True, "write_allowlist": allowlist})):
            with self.subTest(gate=name):
                auditor = _auditor(self.recorder.origin, cls, **options)
                result = self.send(auditor, "PATCH", "/users/1002", {"role": "admin"})
                self.assert_refused(result, [], "write_authorization", "auditor")

    def test_an_authorized_write_must_route_to_the_allowlisted_operation_below_the_target(self) -> None:
        auditor = _auditor(self.recorder.origin + "/api", _StateAuthorityAuditor, allow_write_tests=True,
                           write_allowlist=["PATCH /users/{id}"])
        base = self.recorder.origin + "/api"
        for method, url in (("PUT", base + "/users/1002"), ("DELETE", base + "/users/1002"),
                            ("PATCH", base + "/users/1002/role"), ("PATCH", base + "/accounts/1002"),
                            ("PATCH", self.recorder.origin + "/users/1002"),
                            ("PATCH", base.replace("127.0.0.1", "localhost") + "/users/1002"),
                            ("PATCH", base + "/users/%2e%2e/1002"), ("PATCH", base + "/users/a%2fb")):
            with self.subTest(method=method, url=url):
                result = auditor._http_request(method, url, data={"role": "admin"}, identity_name="visitor")
                self.assertEqual(result.status, 0)
                self.assertEqual(self.recorder.take(), [])
                self.assertIsNotNone(result.refusal)

    def test_the_gated_write_is_sent_with_a_fresh_authorization(self) -> None:
        auditor = _auditor(self.recorder.origin, _StateAuthorityAuditor, allow_write_tests=True,
                           write_allowlist=["PATCH /users/{id}"])
        seen: List[Tuple[str, Optional[WriteAuthorization]]] = []
        original_send = auditor._transport.send

        def spy(method: str, url: str, headers: Any, data: Any = None, content_type: str = "application/json",
                **options: Any) -> HTTPResult:
            seen.append((method, options.get("write_authorization")))
            return original_send(method, url, headers, data, content_type, **options)

        auditor._transport.send = spy  # type: ignore[method-assign]
        for _ in range(2):
            result = self.send(auditor, "PATCH", "/users/1002", {"role": "user"})
            self.assertEqual(result.status, 200)
        self.assertEqual([item["method"] for item in self.recorder.take()], ["PATCH", "PATCH"])
        authorizations = [authorization for _, authorization in seen]
        self.assertEqual(len(authorizations), 2)
        self.assertTrue(all(isinstance(item, WriteAuthorization) for item in authorizations))
        self.assertIsNot(authorizations[0], authorizations[1])
        self.assertEqual({(item.method, item.url) for item in authorizations if item is not None},
                         {("PATCH", self.recorder.origin + "/users/1002")})
        # Reads carry no authorization.
        self.assertEqual(self.send(auditor, "GET", "/users/1002").status, 200)
        self.assertIsNone(seen[-1][1])

    def test_post_is_sent_only_to_a_declared_read_only_operation(self) -> None:
        declared = {"POST /users/search": {"read_only": True, "body": {"q": "x"}},
                    "POST /users/import": {"read_only": True, "body": {"q": "x"}}}
        auditor = _auditor(self.recorder.origin, bola_config=declared)
        self.assertEqual(self.send(auditor, "POST", "/users/search", {"q": "x"}).status, 200)
        self.assertEqual([item["path"] for item in self.recorder.take()], ["/users/search"])
        # Documented but not declared; declared but its metadata names a write; undocumented.
        for path, signal in (("/users/lookup", "post_read_only_declaration"), ("/users/import", "path"),
                             ("/users/elsewhere", "post_read_only_declaration"),
                             ("/users/search/extra", "post_read_only_declaration")):
            with self.subTest(path=path):
                result = self.send(auditor, "POST", path, {"q": "x"})
                self.assert_refused(result, [], signal, "auditor")
        # The declaration is read when the request is made, as the scan reads it.
        auditor.bola_config["POST /users/lookup"] = {"read_only": True}
        self.assertEqual(self.send(auditor, "POST", "/users/lookup", {"q": "x"}).status, 200)
        self.assertEqual([item["path"] for item in self.recorder.take()], ["/users/lookup"])
        auditor.bola_config["POST /users/search"] = {"read_only": False}
        self.assert_refused(self.send(auditor, "POST", "/users/search", {"q": "x"}), [],
                            "post_read_only_declaration", "auditor")

    def test_the_mass_assignment_flow_still_writes_and_restores(self) -> None:
        auditor = _auditor(self.recorder.origin, _RecorderAuthorityAuditor, allow_write_tests=True,
                           write_allowlist=["PATCH /users/{id}"],
                           readback_config={"PATCH /users/{id}": {"path": "/users/{id}", "field_map": {"role": "role"},
                                                                  "consistency": "strong", "readback_attempts": 1,
                                                                  "readback_delay": 0}})
        _RecorderAuthorityAuditor.recorder = self.recorder
        with self.recorder.lock:
            self.recorder.document = {"id": "1002", "role": "user"}
        endpoints = auditor.parser.get_endpoints()
        patch_endpoint = next(ep for ep in endpoints if ep["method"] == "PATCH")
        with contextlib.redirect_stdout(io.StringIO()):
            auditor.audit_endpoint_mass_assignment(patch_endpoint, endpoints)
        writes = [item for item in self.recorder.take() if item["method"] == "PATCH"]
        self.assertEqual(len(writes), 2, "one mutation and one verified restore")
        self.assertEqual(json.loads(writes[-1]["body"]), {"role": "user"})
        self.assertEqual(self.recorder.document["role"], "user")
        record = next(item for item in auditor.results if item["check"] == "MASS_ASSIGNMENT")
        self.assertTrue(record["evidence"]["rollback_verified"])
        self.assertEqual(record["verdict"], "CONFIRMED")


class _RecorderAuthorityAuditor(APISentinelAuditor):
    recorder: _Recorder

    def _authoritative_patch_state(self, ep: Dict[str, Any], mutation_url: str,
                                   readback: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self.recorder.lock:
            return dict(self.recorder.document)


# ---------------------------------------------------------------------------
# Refusals and report conclusions
# ---------------------------------------------------------------------------

class RefusalConclusionTests(_LoopbackCase):
    class _TransportOnly(APISentinelAuditor):
        """Simulates an auditor layer that missed a request: only the transport base policy decides."""

        def _request_risk(self, method: str, url: str) -> Optional[Dict[str, str]]:
            return None

    def test_a_transport_only_refusal_of_a_new_word_never_concludes_secure(self) -> None:
        kind = {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}
        spec = copy.deepcopy(SPEC)
        spec["paths"] = {"/reports/{kind}": {"get": {"operationId": "getReportView", "parameters": [kind],
                                                      "responses": {"200": {"description": "ok"}}}}}
        folder = tempfile.TemporaryDirectory(prefix="granttrace-transport-only-")
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "openapi.json"
        path.write_text(json.dumps(spec), encoding="utf-8")
        for value in ("refund", "deleteall", "purge"):
            with self.subTest(value=value):
                auditor = self._TransportOnly(
                    str(path), self.recorder.origin, request_delay=0, max_workers=1,
                    identities_config=copy.deepcopy(IDENTITIES),
                    parameter_values={"GET /reports/{kind}": {"owner": {"kind": value}, "visitor": {"kind": value}}})
                endpoint = auditor.parser.get_endpoints()[0]
                with contextlib.redirect_stdout(io.StringIO()):
                    auditor.audit_endpoint_bola(endpoint)
                self.assertEqual(self.recorder.take(), [])
                self.assertTrue(auditor.results)
                for record in auditor.results:
                    self.assertNotIn(record["verdict"], CONCLUSIVE_NEGATIVE)
                    self.assertGreaterEqual(record["evidence"].get("safety_refusals", 0), 1)
                    # Round four: the read policy gate (RC-1), which a subclass cannot override, refuses
                    # the GET in the auditor before the transport base policy is reached.
                    self.assertEqual(record["evidence"].get("policy_layer"), "auditor")
                self.assertEqual(auditor.stats["secure_endpoints"], 0)

    def test_overriding_the_private_request_check_cannot_open_the_write_gates(self) -> None:
        # _request_risk is a private policy method: replacing it is not a supported extension and
        # changes only the auditor's own layer, never whether a write is authorized.
        auditor = _auditor(self.recorder.origin, self._TransportOnly)
        for method in ("PATCH", "PUT", "DELETE"):
            with self.subTest(method=method):
                result = auditor._http_request(method, self.recorder.origin + "/users/1002", data={"role": "admin"},
                                               identity_name="visitor")
                self.assert_refused(result, [], "write_authorization", "auditor")

    def test_a_refused_write_is_recorded_as_a_refusal_not_a_transport_failure(self) -> None:
        auditor = _auditor(self.recorder.origin)
        result = auditor._http_request("PATCH", self.recorder.origin + "/users/1002", data={"role": "admin"},
                                       identity_name="visitor")
        self.assertIsNotNone(result.refusal)
        refusals = getattr(auditor._request_accounting, "refusals", None) or []
        self.assertEqual([item["safety_signal"] for item in refusals], ["write_authorization"])


# ---------------------------------------------------------------------------
# Fail-closed branches of the new checks
# ---------------------------------------------------------------------------

class FailClosedBranchTests(_LoopbackCase):
    """Every branch that cannot decide refuses; none of them lets a request leave."""

    def test_an_authorization_is_used_only_for_its_own_request(self) -> None:
        url = self.recorder.origin + "/users/1001"
        authorization = WriteAuthorization("PATCH", url)
        self.assertFalse(authorization.use("PUT", url))
        self.assertFalse(authorization.use("PATCH", url + "/x"))
        self.assertTrue(authorization.allows("PATCH", url))
        self.assertTrue(authorization.use("PATCH", url))
        self.assertFalse(authorization.use("PATCH", url))
        self.assertFalse(authorization.allows("PATCH", url))

    def test_an_authorization_used_after_the_decision_is_refused(self) -> None:
        # Another request uses the authorization between this request's decision and its send.
        transport = _transport()
        url = self.recorder.origin + "/users/1001"
        authorization = WriteAuthorization("PATCH", url)
        with unittest.mock.patch.object(WriteAuthorization, "use", return_value=False):
            attempts: List[int] = []
            result = transport.send("PATCH", url, {}, {"role": "x"}, write_authorization=authorization,
                                    on_attempt=lambda: attempts.append(1))
        self.assert_refused(result, attempts, "write_authorization", "transport_base")

    def test_the_write_decision_refuses_an_invalid_method(self) -> None:
        from granttrace.transport import write_authorization_risk

        for method in ("GET ", "", "PA TCH"):
            with self.subTest(method=method):
                risk = write_authorization_risk(method, self.recorder.origin + "/x", None)
                self.assertIsNotNone(risk)
                assert risk is not None
                self.assertEqual(risk["safety_signal"], "method")

    def test_a_prebuilt_request_with_an_invalid_method_and_a_body_is_refused_for_its_method(self) -> None:
        request = urllib.request.Request(self.recorder.origin + "/users/1001", data=b"{}", method="GET ")
        decision = _transport().request_decision(request)
        self.assertIsNotNone(decision)
        assert decision is not None
        self.assertEqual(decision["safety_signal"], "method")
        self.assertEqual(decision["policy_layer"], "transport_request")

    def test_target_paths_outside_or_unparseable_are_never_authorized(self) -> None:
        auditor = _auditor(self.recorder.origin + "/api", _StateAuthorityAuditor, allow_write_tests=True,
                           write_allowlist=["PATCH /users/{id}"],
                           bola_config={"POST /users/search": {"read_only": True}})
        base = self.recorder.origin + "/api"
        self.assertEqual(auditor._target_path(base), "/")
        self.assertEqual(auditor._target_path(base + "/users/1"), "/users/1")
        self.assertIsNone(auditor._target_path(self.recorder.origin + "/apiv2/users/1"))
        self.assertIsNone(auditor._target_path("http://[::1/users/1"))
        self.assertIsNone(auditor._target_path(None))  # type: ignore[arg-type]
        for url in (self.recorder.origin + "/users/search", "http://[::1/api/users/search"):
            with self.subTest(post=url):
                risk = auditor._post_declaration_risk(url)
                self.assertIsNotNone(risk)
                assert risk is not None
                self.assertEqual(risk["safety_signal"], "post_read_only_declaration")
        self.assertIsNone(auditor._post_declaration_risk(base + "/users/search"))
        self.assertIsNone(auditor._write_request_risk("PATCH", base + "/users/1002"))
        self.assertIsNotNone(auditor._write_request_risk("PATCH", "http://[::1/api/users/1002"))
        self.assertEqual(self.recorder.take(), [])

    def test_a_write_check_that_cannot_run_refuses(self) -> None:
        auditor = _auditor(self.recorder.origin, _StateAuthorityAuditor, allow_write_tests=True,
                           write_allowlist=["PATCH /users/{id}"])
        url = self.recorder.origin + "/users/1002"
        with unittest.mock.patch("granttrace.auditor.read_path_risk", side_effect=ValueError("cannot parse")):
            self.assertIsNotNone(auditor._write_request_risk("PATCH", url))
        with unittest.mock.patch("granttrace.auditor.WriteAuthorization", side_effect=ValueError("cannot build")):
            result = auditor._http_request("PATCH", url, data={"role": "user"}, identity_name="visitor")
        self.assert_refused(result, [], "write_authorization", "auditor")
        self.assertEqual(auditor.stats["transport_attempts"], 0)


if __name__ == "__main__":
    unittest.main()
