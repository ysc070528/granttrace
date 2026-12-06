"""An Anonymous denial is not evidence of authentication when Anonymous lacks the shared gateway header.

With identity_isolation.shared_gateway_headers, Owner, Visitor and roles send an application-level
gateway key that Anonymous does not send. A gateway rejects such a request for the missing key before
the application checks authentication, so a clean Anonymous denial does not show that the operation
requires a per-identity credential. A backend that identifies callers by the shared key alone answers
any holder of the key with the Owner's data, and the scan must not report its authentication as SECURE.
The checks that rest on the Anonymous denial alone (BROKEN_AUTH and Anonymous property rules) are
INCONCLUSIVE in that case; checks that compare identities which all send the shared header keep
their verdicts. Without a shared header nothing changes.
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
from typing import Any, Dict, List, Optional, Tuple

from granttrace import cli as api_sentinel
from granttrace.auditor import APISentinelAuditor
from granttrace.authorization import AuthorizationEvidence
from granttrace.identity_auth import UNVERIFIED_BINDING_NOTICE
from granttrace.models import HTTPResult, Verdict

GATEWAY_KEY = "gatewayKey-anon-shared-5821"
TOKENS = {
    "owner": "Bearer ownerJwt-anon-1111aaaa",
    "visitor": "Bearer visitorJwt-anon-2222bbbb",
    "admin": "Bearer adminJwt-anon-3333cccc",
    "viewer": "Bearer viewerJwt-anon-4444dddd",
}
SECRETS = (GATEWAY_KEY, *(token.split()[1] for token in TOKENS.values()))
KEY = {"type": "apiKey", "in": "header", "name": "X-API-Key"}
BEARER = {"type": "http", "scheme": "bearer"}
AND = [{"ApiKeyAuth": [], "BearerAuth": []}]
OPT_IN = {"shared_gateway_headers": ["X-API-Key"]}
PLAIN_DENIAL = {"error": "Unauthorized"}
KONG_DENIAL = {"message": "No API key found in request"}
OWNER_DATA = {"id": "1001", "email": "owner-anon@example.test", "ssn": "ssn-owner-1001"}
VISITOR_DATA = {"id": "1002", "email": "visitor-anon@example.test", "ssn": "ssn-visitor-1002"}
ANONYMOUS_DEPENDENT = ("BROKEN_AUTH", "BOPLA")


def get_op(operation_id: str, with_id: bool = True) -> Dict[str, Any]:
    operation: Dict[str, Any] = {"operationId": operation_id, "responses": {"200": {"description": "OK"}}}
    if with_id:
        operation["parameters"] = [{"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}]
    return operation


def make_spec(*, gateway: bool = True) -> Dict[str, Any]:
    schemes = {"ApiKeyAuth": KEY, "BearerAuth": BEARER} if gateway else {"BearerAuth": BEARER}
    return {
        "openapi": "3.0.3",
        "info": {"title": "Shared gateway anonymous denial", "version": "1.0"},
        "components": {"securitySchemes": schemes},
        "security": AND if gateway else [{"BearerAuth": []}],
        "paths": {
            "/users/{id}": {"get": get_op("getUser")},
            "/profile": {"get": get_op("getProfile", with_id=False)},
            "/admin/settings": {"get": get_op("getAdminSettings", with_id=False)},
        },
    }


def identities(*, gateway: bool = True, roles: bool = False) -> Dict[str, Any]:
    headers = {"X-API-Key": GATEWAY_KEY} if gateway else {}
    result: Dict[str, Any] = {
        "owner": {"id": "1001", "token": TOKENS["owner"], "headers": dict(headers), "parameters": {"id": "1001"}},
        "visitor": {"id": "1002", "token": TOKENS["visitor"], "headers": dict(headers), "parameters": {"id": "1002"}},
        "anonymous": {},
    }
    if roles:
        result["roles"] = {
            "admin": {"role": "administrator", "token": TOKENS["admin"], "headers": dict(headers)},
            "viewer": {"role": "viewer", "token": TOKENS["viewer"], "headers": dict(headers)},
        }
    return result


POLICY = {
    "bola": {
        "GET /users/{id}": {"resource_id_paths": ["id"], "private_data_paths": ["ssn"]},
        "GET /profile": {"private_data_paths": ["ssn"]},
        "GET /admin/settings": {"required_role": "administrator", "private_data_paths": ["signing_key"]},
    },
    "bopla": {
        "GET /users/{id}": {
            "policy_id": "users_email", "context_id": "user_detail", "resource_binding": {"id": "1001"},
            "fields": [{"rule_id": "email_rule", "path": "email", "baseline_representation": "full_private_value",
                        "value_is_resource_specific": True,
                        "access": {"owner": "allow", "visitor": "deny", "anonymous": "deny"}}],
        },
    },
}


class LoopbackScan(unittest.TestCase):
    """A loopback API behind a gateway that rejects requests without the shared key.

    ``bearer``: the application identifies the caller by its Bearer token (a correct backend).
    ``key_only``: the application identifies every holder of the key as the Owner and ignores Bearer.
    ``no_gateway``: a plain Bearer API with no shared header at all.
    """

    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="gt-anon-gateway-"))
        self.mode = "bearer"
        self.denial: Dict[str, Any] = PLAIN_DENIAL
        self.seen: List[Dict[str, Any]] = []
        outer = self

        class Api(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                key, auth = self.headers.get("X-API-Key"), self.headers.get("Authorization")
                outer.seen.append({"path": self.path, "key": key, "auth": auth})
                status, body = outer.answer(self.path.split("?")[0], key, auth)
                raw = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.target = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def answer(self, path: str, key: Optional[str], auth: Optional[str]) -> Tuple[int, Dict[str, Any]]:
        if self.mode != "no_gateway" and key != GATEWAY_KEY:
            return 401, self.denial
        if self.mode == "key_only":
            caller: Optional[str] = "owner"
        else:
            caller = next((name for name, token in TOKENS.items() if token == auth), None)
            if caller is None:
                return 401, {"error": "Unauthorized"}
        if path == "/users/1001":
            return (200, OWNER_DATA) if caller in ("owner", "admin") else (403, {"error": "Forbidden"})
        if path == "/users/1002":
            return (200, VISITOR_DATA) if caller in ("visitor", "admin") else (403, {"error": "Forbidden"})
        if path == "/profile":
            return 200, OWNER_DATA if caller in ("owner", "admin") else VISITOR_DATA if caller == "visitor" else {}
        if path == "/admin/settings":
            if caller in ("owner", "admin"):
                return 200, {"signing_key": "admin-only-signing-key"}
            return 403, {"error": "Forbidden"}
        return 404, {"error": "Not found"}

    def write(self, name: str, payload: Dict[str, Any]) -> Path:
        path = self.folder / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def assert_no_secrets(self, text: str) -> None:
        for secret in SECRETS:
            self.assertNotIn(secret, text)

    def scan(self, config: Dict[str, Any], spec: Dict[str, Any]) -> Tuple[int, str, Dict[str, Any]]:
        spec_path, config_path = self.write("spec.json", spec), self.write("config.json", config)
        report = self.folder / "report.json"
        args = ["--spec", str(spec_path), "--config", str(config_path), "--target", self.target, "--delay", "0",
                "--export-json", str(report), "--output", str(self.folder / "report.html")]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = api_sentinel.main(args)
        output = out.getvalue() + err.getvalue()
        self.assert_no_secrets(output)
        payload = json.loads(report.read_text(encoding="utf-8")) if report.exists() else {}
        self.assert_no_secrets(json.dumps(payload))
        return code, output, payload

    @staticmethod
    def records(report: Dict[str, Any], check: str) -> List[Dict[str, Any]]:
        return [result for result in report["results"] if result["check"] == check]

    @staticmethod
    def anonymous_records(report: Dict[str, Any]) -> List[Dict[str, Any]]:
        """BROKEN_AUTH records and the Anonymous property records: decided on the Anonymous denial alone."""
        return [result for result in report["results"]
                if result["check"] == "BROKEN_AUTH"
                or (result["check"] == "BOPLA"
                    and (result["evidence"].get("decision_evidence") or {}).get("subject_identity") == "anonymous")]


class KeyIdentifiedBackendTests(LoopbackScan):
    """IND-06: a backend that identifies callers by the shared key alone never yields SECURE."""

    def test_no_secure_result_for_any_gateway_denial_body(self) -> None:
        self.mode = "key_only"
        config = {"identities": identities(roles=True), "identity_isolation": OPT_IN, **POLICY}
        for label, body in (("plain", PLAIN_DENIAL), ("kong", KONG_DENIAL)):
            with self.subTest(denial=label):
                self.denial = body
                self.seen.clear()
                code, output, report = self.scan(config, make_spec())
                self.assertIn(code, (0, 1), output)
                self.assertTrue(self.seen)
                self.assertEqual(report["identity_isolation"]["backend_identity_binding"], "unverified")
                secure = [(r["check"], r["endpoint"]) for r in report["results"] if r["verdict"] == "SECURE"]
                self.assertEqual(secure, [], report["results"])
                self.assertTrue(self.records(report, "BROKEN_AUTH"))
                if body is PLAIN_DENIAL:
                    # The key-only backend is still found where identities that send the key are compared.
                    # (A Kong-style body is not an explicit denial, so nothing that needs one concludes.)
                    self.assertIn("CONFIRMED", [r["verdict"] for r in self.records(report, "BOLA")])

    def test_broken_auth_is_inconclusive_and_says_why(self) -> None:
        self.mode = "key_only"
        # Without a property policy the report keeps each record's reason (no property privacy boundary).
        config = {"identities": identities(), "identity_isolation": OPT_IN, "bola": POLICY["bola"]}
        code, output, report = self.scan(config, make_spec())
        self.assertIn(code, (0, 1), output)
        broken_auth = self.records(report, "BROKEN_AUTH")
        self.assertTrue(broken_auth)
        for record in broken_auth:
            with self.subTest(endpoint=record["endpoint"]):
                self.assertEqual(record["verdict"], "INCONCLUSIVE")
                self.assertEqual(record["evidence"]["reason_category"], "insufficient_evidence")
                decision = record["evidence"]["decision_evidence"]
                self.assertIs(decision["anonymous_without_shared_gateway_header"], True)
                self.assertIn("application_anonymous_denial", decision["missing_evidence"])
                self.assertIn("shared gateway header", record["reason"])
        # Anonymous was sent exactly as configured: no shared key, no credential.
        anonymous = [r for r in self.seen if not r["auth"]]
        self.assertTrue(anonymous)
        self.assertTrue(all(r["key"] is None for r in anonymous))


class BearerBoundBackendTests(LoopbackScan):
    """A correct backend: only the Anonymous-dependent conclusions change."""

    def test_anonymous_dependent_checks_are_inconclusive_and_the_rest_keep_their_verdicts(self) -> None:
        self.mode = "bearer"
        config = {"identities": identities(roles=True), "identity_isolation": OPT_IN, **POLICY}
        code, output, report = self.scan(config, make_spec())
        self.assertEqual(code, 0, output)
        anonymous = self.anonymous_records(report)
        self.assertEqual({r["check"] for r in anonymous}, set(ANONYMOUS_DEPENDENT))
        self.assertEqual({r["verdict"] for r in anonymous}, {"INCONCLUSIVE"}, anonymous)
        verdicts = {(r["check"], r["endpoint"],
                     ((r.get("evidence") or {}).get("decision_evidence") or {}).get("subject_identity")): r["verdict"]
                    for r in report["results"]}
        self.assertEqual(verdicts[("BOLA", "GET /users/{id}", None)], "SECURE")
        self.assertEqual(verdicts[("BOLA", "GET /admin/settings", None)], "SECURE")
        self.assertEqual(verdicts[("RBAC", "GET /admin/settings", None)], "SECURE")  # the viewer role probe
        self.assertEqual(verdicts[("BOPLA", "GET /users/{id}", "visitor")], "SECURE")


class PrivacyBoundaryTests(LoopbackScan):
    """The property privacy boundary omits reasons and responses, never the decision's boolean flags."""

    def test_sanitized_records_keep_the_gateway_flag(self) -> None:
        self.mode = "bearer"
        config = {"identities": identities(), "identity_isolation": OPT_IN, **POLICY}
        code, output, report = self.scan(config, make_spec())
        self.assertEqual(code, 0, output)
        sanitized = [r for r in self.anonymous_records(report) if r["endpoint"] == "GET /users/{id}"]
        self.assertEqual({r["check"] for r in sanitized}, set(ANONYMOUS_DEPENDENT))
        for record in sanitized:
            with self.subTest(check=record["check"]):
                # GET /users/{id} has a property policy: its records cross the privacy boundary.
                self.assertEqual(record["reason"], "Property privacy boundary: response details omitted")
                self.assertEqual(record["verdict"], "INCONCLUSIVE")
                decision = record["evidence"]["decision_evidence"]
                self.assertIs(decision["anonymous_without_shared_gateway_header"], True)
                self.assertIn("application_anonymous_denial", decision["missing_evidence"])


class NoSharedHeaderTests(LoopbackScan):
    """Without a shared header, a clean Anonymous denial still concludes SECURE (no change)."""

    def test_plain_bearer_api_keeps_secure_broken_auth(self) -> None:
        self.mode = "no_gateway"
        config = {"identities": identities(gateway=False), **POLICY}
        code, output, report = self.scan(config, make_spec(gateway=False))
        self.assertEqual(code, 0, output)
        self.assertNotIn("identity_isolation", report)
        broken_auth = self.records(report, "BROKEN_AUTH")
        self.assertTrue(broken_auth)
        self.assertEqual({r["verdict"] for r in broken_auth}, {"SECURE"})
        for record in self.anonymous_records(report):
            self.assertNotIn("anonymous_without_shared_gateway_header", record["evidence"]["decision_evidence"])


class HeaderComparisonTests(unittest.TestCase):
    """Which Anonymous requests can be rejected by the gateway for the shared header."""

    def auditor(self, isolation: Optional[Dict[str, Any]] = OPT_IN) -> APISentinelAuditor:
        folder = Path(tempfile.mkdtemp(prefix="gt-anon-helper-"))
        spec = folder / "spec.json"
        spec.write_text(json.dumps(make_spec()), encoding="utf-8")
        ids = identities()
        if isolation is None:
            ids["visitor"]["headers"] = {"X-API-Key": GATEWAY_KEY + "-visitor"}
        return APISentinelAuditor(str(spec), "http://127.0.0.1:9", request_delay=0, max_workers=1,
                                  identities_config=ids, **({"identity_isolation": isolation} if isolation else {}))

    def test_comparison(self) -> None:
        auditor = self.auditor()
        owner = {"Authorization": TOKENS["owner"], "X-API-Key": GATEWAY_KEY}
        cases = {
            "anonymous without the header": ({}, True),
            "anonymous with the same value": ({"x-api-key": GATEWAY_KEY}, False),
            # Header names are case-insensitive: the same value under another spelling is the same header.
            "anonymous with the same value, upper case name": ({"X-API-KEY": GATEWAY_KEY}, False),
            "anonymous with the same value, mixed case name": ({"x-ApI-kEy": GATEWAY_KEY}, False),
            "anonymous with another value": ({"X-API-Key": GATEWAY_KEY + "-other"}, True),
            "anonymous with another value, upper case name": ({"X-API-KEY": GATEWAY_KEY + "-other"}, True),
            "anonymous with an empty value": ({"X-API-Key": ""}, True),
        }
        for label, (anonymous, expected) in cases.items():
            with self.subTest(case=label):
                self.assertIs(auditor._anonymous_lacks_shared_gateway_header(owner, anonymous), expected)
        lower_owner = {"authorization": TOKENS["owner"], "x-api-key": GATEWAY_KEY}
        self.assertIs(auditor._anonymous_lacks_shared_gateway_header(lower_owner, {"X-Api-Key": GATEWAY_KEY}), False)
        self.assertIs(auditor._anonymous_lacks_shared_gateway_header(lower_owner, {}), True)
        # An operation whose Owner request does not send the header has nothing for the gateway to miss.
        self.assertIs(auditor._anonymous_lacks_shared_gateway_header({"Authorization": TOKENS["owner"]}, {}), False)

    def test_without_an_authorized_shared_header_nothing_changes(self) -> None:
        auditor = self.auditor(isolation=None)
        owner = {"Authorization": TOKENS["owner"], "X-API-Key": GATEWAY_KEY}
        self.assertIs(auditor._anonymous_lacks_shared_gateway_header(owner, {}), False)


class EvaluatorTests(unittest.TestCase):
    """The decision itself: only a SECURE that rests on the Anonymous denial changes."""

    @staticmethod
    def result(status: int, body: Dict[str, Any]) -> HTTPResult:
        return HTTPResult(status=status, body=json.dumps(body), headers={"Content-Type": "application/json"})

    def evaluate(self, anonymous: HTTPResult, flag: bool) -> Dict[str, Any]:
        return AuthorizationEvidence.evaluate_auth(
            self.result(200, OWNER_DATA), anonymous, requires_auth=True, private_data_paths=["ssn"],
            anonymous_without_shared_gateway_header=flag)

    def test_clean_denial(self) -> None:
        denial = self.result(401, PLAIN_DENIAL)
        self.assertEqual(self.evaluate(denial, False)["verdict"], Verdict.SECURE)
        decision = self.evaluate(denial, True)
        self.assertEqual(decision["verdict"], Verdict.INCONCLUSIVE)
        self.assertIs(decision["evidence"]["anonymous_without_shared_gateway_header"], True)
        self.assertIn("application_anonymous_denial", decision["evidence"]["missing_evidence"])

    def test_exposure_is_still_confirmed(self) -> None:
        exposed = self.result(200, OWNER_DATA)
        self.assertEqual(self.evaluate(exposed, True)["verdict"], Verdict.CONFIRMED)
        self.assertEqual(self.evaluate(exposed, False)["verdict"], Verdict.CONFIRMED)


class NoticeTests(unittest.TestCase):
    """The report notice says what the scan does, not that SECURE cannot occur."""

    def test_notice_names_the_anonymous_dependent_checks(self) -> None:
        for check in ANONYMOUS_DEPENDENT:
            self.assertIn(check, UNVERIFIED_BINDING_NOTICE)
        self.assertIn("INCONCLUSIVE", UNVERIFIED_BINDING_NOTICE)


if __name__ == "__main__":
    unittest.main()
