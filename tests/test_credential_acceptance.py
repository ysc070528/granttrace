"""A denial of the Visitor's or a role's request is authorization evidence only when its credential was accepted.

401 Unauthorized says the server did not accept the request's credential (expired, revoked or
malformed), and a response identical to the one Anonymous receives does not show that the credential
was accepted either (for example a session that expired behind an API that answers unauthenticated
requests with 403). Collection BOLA, BFLA, RBAC and the Visitor's BOPLA field rules have no Visitor
own-resource baseline in the same batch, so such a denial is INCONCLUSIVE there instead of SECURE.
Where a valid Visitor own-resource baseline is in the batch (object BOLA, BFLA on an object operation,
the Visitor's field rules there), it shows the credential was accepted for that request only: it
excuses a non-401 denial identical to Anonymous's, never a 401 to the cross-resource request, which is
sent first (an own-resource endpoint that checks no credential, or a token not yet valid then). A
forbidden Visitor whose denial differs from the Anonymous one still concludes SECURE.

Frameworks and gateways add per-request tracing members (request_id, trace_id, timestamp; the
ResponseDiffEngine.TRACING_KEYS a clean denial may carry) to every denial, so a rejected credential's
denial differs from Anonymous's in those members alone: it is the same denial.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

from granttrace import cli as api_sentinel
from granttrace.authorization import CREDENTIAL_NOT_SHOWN_REASON, AuthorizationEvidence
from granttrace.bopla import BOPLAEvidence
from granttrace.diff import ResponseDiffEngine
from granttrace.models import HTTPResult, Verdict

TOKENS = {
    "owner": "Bearer ownerJwt-cred-1111aaaa",
    "visitor": "Bearer visitorJwt-cred-2222bbbb",
    "admin": "Bearer adminJwt-cred-3333cccc",
    "viewer": "Bearer viewerJwt-cred-4444dddd",
}
SECRETS = tuple(token.split()[1] for token in TOKENS.values())
UNAUTHORIZED = (401, {"error": "Unauthorized"})
FORBIDDEN = (403, {"error": "Forbidden"})
DRF_NOT_AUTHENTICATED = (403, {"detail": "Authentication credentials were not provided."})
TOKEN_EXPIRED = (401, {"error": "Token expired"})
NOT_YOURS_401 = (401, {"error": "Forbidden"})  # an API that answers authorization denials with 401
OWNER_DATA = {"id": "1001", "email": "owner-cred@example.test", "ssn": "ssn-owner-1001"}
VISITOR_DATA = {"id": "1002", "email": "visitor-cred@example.test", "ssn": "ssn-visitor-1002"}
PAYROLL = {"id": "1001", "ssn": "ssn-owner-payroll-1001"}
SETTINGS = {"signing_key": "admin-only-signing-key-77"}

SPEC = {
    "openapi": "3.0.3",
    "info": {"title": "Credential acceptance", "version": "1.0"},
    "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
    "security": [{"BearerAuth": []}],
    "paths": {
        "/users/{id}": {"get": {"operationId": "getUser", "responses": {"200": {"description": "OK"}},
                                "parameters": [{"name": "id", "in": "path", "required": True,
                                                "schema": {"type": "string"}}]}},
        "/team/payroll": {"get": {"operationId": "getTeamPayroll", "responses": {"200": {"description": "OK"}}}},
        "/admin/settings": {"get": {"operationId": "getAdminSettings", "responses": {"200": {"description": "OK"}}}},
        "/accounts/{id}/audit": {"get": {"operationId": "getAccountAudit", "responses": {"200": {"description": "OK"}},
                                         "parameters": [{"name": "id", "in": "path", "required": True,
                                                         "schema": {"type": "string"}}]}},
    },
}
IDENTITIES = {
    "owner": {"id": "1001", "token": TOKENS["owner"], "parameters": {"id": "1001"}},
    "visitor": {"id": "1002", "token": TOKENS["visitor"], "parameters": {"id": "1002"}},
    "anonymous": {},
    "roles": {"admin": {"role": "administrator", "token": TOKENS["admin"]},
              "viewer": {"role": "viewer", "token": TOKENS["viewer"]}},
}
BOLA = {
    "GET /users/{id}": {"resource_id_paths": ["id"], "private_data_paths": ["ssn"]},
    "GET /team/payroll": {"private_data_paths": ["ssn"]},
    "GET /admin/settings": {"required_role": "administrator", "owner_role": "administrator",
                            "visitor_role": "user", "private_data_paths": ["signing_key"]},
    # BFLA on an object operation: the Visitor's own audit log is the own-resource baseline.
    "GET /accounts/{id}/audit": {"resource_id_paths": ["id"], "required_role": "administrator",
                                 "owner_role": "administrator", "visitor_role": "user",
                                 "private_data_paths": ["audit"]},
}
BOPLA = {
    "GET /users/{id}": {
        "policy_id": "user_email", "context_id": "user_detail", "resource_binding": {"id": "1001"},
        "fields": [{"rule_id": "email_rule", "path": "email", "baseline_representation": "full_private_value",
                    "value_is_resource_specific": True,
                    "access": {"owner": "allow", "visitor": "deny", "anonymous": "deny"}}],
    },
    "GET /team/payroll": {
        "policy_id": "payroll_ssn", "context_id": "team_payroll", "resource_binding": {"id": "1001"},
        "fields": [{"rule_id": "ssn_rule", "path": "ssn", "baseline_representation": "full_private_value",
                    "value_is_resource_specific": True,
                    "access": {"owner": "allow", "visitor": "deny", "anonymous": "deny"}}],
    },
}


def drf_request_id(body: Dict[str, Any], n: int) -> Dict[str, Any]:
    return dict(body, request_id=f"req-{n:06d}")


def spring_timestamp(body: Dict[str, Any], n: int) -> Dict[str, Any]:
    return dict(body, timestamp=f"2026-12-01T08:{n // 60 % 60:02d}:{n % 60:02d}.{n % 1000:03d}+00:00")


def problem_trace_id(body: Dict[str, Any], n: int) -> Dict[str, Any]:
    return dict(body, traceId=f"00-{n:032x}-{n:016x}-01")


def nested_request_id(body: Dict[str, Any], n: int) -> Dict[str, Any]:
    return {"error": dict(body["error"], requestId=f"{n:08x}-0000-4000-8000-{n:012x}"),
            "meta": {"timestamp": 1796100000000 + n}}


# How a framework answers an unauthenticated request and a forbidden one, and the tracing it adds to each.
TRACED_DENIALS = {
    "DRF request_id": (drf_request_id, (403, {"detail": "Authentication credentials were not provided."}),
                       (403, {"detail": "You do not have permission to access this resource."})),
    "Spring timestamp": (spring_timestamp, (403, {"status": 403, "error": "Forbidden", "message": "Not authenticated"}),
                         (403, {"status": 403, "error": "Forbidden", "message": "Access Denied"})),
    "RFC 9457 traceId": (problem_trace_id,
                         (403, {"type": "about:blank", "title": "Forbidden", "status": 403,
                                "detail": "Authentication required"}),
                         (403, {"type": "about:blank", "title": "Forbidden", "status": 403,
                                "detail": "Insufficient permissions"})),
    "nested envelope": (nested_request_id, (403, {"error": {"code": 403, "message": "Not authenticated"}}),
                        (403, {"error": {"code": 403, "message": "Access denied"}})),
    "HTTP 200 soft denial": (drf_request_id, (200, {"code": 403, "message": "Forbidden"}),
                             (200, {"code": 403, "message": "Access denied"})),
}

# Records decided on a denial of the Visitor's or a role's request (no own-resource baseline in the batch).
CREDENTIAL_DEPENDENT = {("BOLA", "GET /team/payroll"), ("BOLA", "GET /admin/settings"),
                        ("BFLA", "GET /admin/settings"), ("RBAC", "GET /admin/settings")}


class CredentialScan(unittest.TestCase):
    """A loopback Bearer API whose answers to the Visitor and the viewer role are configurable."""

    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="gt-credential-"))
        self.addCleanup(shutil.rmtree, self.folder, ignore_errors=True)
        self.anonymous_answer: Tuple[int, Dict[str, Any]] = UNAUTHORIZED
        self.forbidden_answer: Tuple[int, Dict[str, Any]] = FORBIDDEN
        # Identities whose credential the server no longer accepts, and its answer to them.
        self.rejected: Dict[str, Tuple[int, Dict[str, Any]]] = {}
        self.seen: List[Dict[str, Any]] = []
        # Adds fresh per-request tracing members to every non-2xx answer when set.
        self.tracing: Optional[Callable[[Dict[str, Any], int], Dict[str, Any]]] = None
        self.traced = 0
        self.lock = threading.Lock()
        outer = self

        class Api(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                auth = self.headers.get("Authorization")
                outer.seen.append({"path": self.path, "auth": auth})
                status, body = outer.answer(self.path.split("?")[0], auth)
                is_denial = status >= 400 or ResponseDiffEngine.assess_response(status, json.dumps(body))["is_auth_denial"]
                if is_denial and outer.tracing is not None:
                    with outer.lock:
                        outer.traced += 1
                        body = outer.tracing(body, outer.traced)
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

    def answer(self, path: str, auth: Optional[str]) -> Tuple[int, Dict[str, Any]]:
        if not auth:
            return self.anonymous_answer
        caller = next((name for name, token in TOKENS.items() if token == auth), None)
        if caller is None:
            return UNAUTHORIZED
        if caller in self.rejected:
            return self.rejected[caller]
        allowed = {"/users/1001": ("owner", "admin"), "/users/1002": ("visitor", "admin"),
                   "/team/payroll": ("owner", "admin"), "/admin/settings": ("owner", "admin"),
                   "/accounts/1001/audit": ("owner", "admin"), "/accounts/1002/audit": ("visitor", "admin")}
        bodies = {"/users/1001": OWNER_DATA, "/users/1002": VISITOR_DATA, "/team/payroll": PAYROLL,
                  "/admin/settings": SETTINGS, "/accounts/1001/audit": {"id": "1001", "audit": "owner-audit-trail-1001"},
                  "/accounts/1002/audit": {"id": "1002", "audit": "visitor-audit-trail-1002"}}
        if path not in allowed:
            return 404, {"error": "Not found"}
        if caller in allowed[path]:
            return 200, bodies[path]
        return self.forbidden_answer

    def scan(self, *, bopla: bool = False, bola: Optional[Dict[str, Any]] = None) -> Tuple[int, str, Dict[str, Any]]:
        config: Dict[str, Any] = {"identities": IDENTITIES, "bola": BOLA if bola is None else bola}
        if bopla:
            config["bopla"] = BOPLA
        spec_path, config_path = self.folder / "spec.json", self.folder / "config.json"
        spec_path.write_text(json.dumps(SPEC), encoding="utf-8")
        config_path.write_text(json.dumps(config), encoding="utf-8")
        report = self.folder / "report.json"
        args = ["--spec", str(spec_path), "--config", str(config_path), "--target", self.target, "--delay", "0",
                "--export-json", str(report), "--output", str(self.folder / "report.html")]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = api_sentinel.main(args)
        output = out.getvalue() + err.getvalue()
        payload = json.loads(report.read_text(encoding="utf-8"))
        for secret in SECRETS:
            self.assertNotIn(secret, output)
            self.assertNotIn(secret, json.dumps(payload))
        return code, output, payload

    @staticmethod
    def verdicts(report: Dict[str, Any]) -> Dict[Tuple[str, str, Optional[str]], str]:
        return {(r["check"], r["endpoint"],
                 ((r.get("evidence") or {}).get("decision_evidence") or {}).get("subject_identity")): r["verdict"]
                for r in report["results"]}

    def assert_no_credential_dependent_secure(self, report: Dict[str, Any]) -> None:
        for record in report["results"]:
            key = (record["check"], record["endpoint"])
            subject = ((record.get("evidence") or {}).get("decision_evidence") or {}).get("subject_identity")
            # The Visitor's BOPLA rule on /users/{id} has a Visitor own-resource baseline; on /team/payroll it has none.
            if key in CREDENTIAL_DEPENDENT or (key == ("BOPLA", "GET /team/payroll") and subject == "visitor"):
                with self.subTest(record=key, subject=subject):
                    self.assertNotIn(record["verdict"], ("SECURE", "PUBLIC", "AUTHORIZED"), record["reason"])


class RejectedCredentialTests(CredentialScan):
    """IND-05: expired, revoked or ignored Visitor and role credentials never yield SECURE."""

    def test_rejected_credentials_never_conclude_secure(self) -> None:
        cases = {
            "401 like Anonymous": (UNAUTHORIZED, UNAUTHORIZED),
            "401 with its own body": (UNAUTHORIZED, TOKEN_EXPIRED),
            "403 like Anonymous (session not recognised)": (DRF_NOT_AUTHENTICATED, DRF_NOT_AUTHENTICATED),
            "200 envelope code 401 token expired (anon 401)": (
                UNAUTHORIZED,
                (200, {"code": 401, "message": "token expired"}),
            ),
            "200 bare code 401 (anon 401)": (
                UNAUTHORIZED,
                (200, {"code": 401}),
            ),
            "200 code 401 with authz message (anon 401)": (
                UNAUTHORIZED,
                (200, {"code": 401, "message": "Access denied"}),
            ),
            "200 envelope code 401 token missing vs expired": (
                (200, {"code": 401, "message": "token missing"}),
                (200, {"code": 401, "message": "token expired"}),
            ),
            "403 Token expired (anon 401)": (
                UNAUTHORIZED,
                (403, {"error": "Token expired"}),
            ),
            "403 invalid token (anon 403 DRF not authenticated)": (
                DRF_NOT_AUTHENTICATED,
                (403, {"message": "invalid token"}),
            ),
        }
        for label, (anonymous, rejected) in cases.items():
            for bopla in (False, True):
                with self.subTest(case=label, bopla=bopla):
                    self.anonymous_answer = anonymous
                    self.rejected = {"visitor": rejected, "viewer": rejected}
                    code, output, report = self.scan(bopla=bopla)
                    self.assertIn(code, (0, 1), output)
                    self.assert_no_credential_dependent_secure(report)
                    verdicts = self.verdicts(report)
                    # Nothing the credential cannot show is concluded; the Owner/Anonymous boundary still is.
                    self.assertNotEqual(verdicts[("BOLA", "GET /users/{id}", None)], "SECURE")
                    self.assertNotEqual(verdicts[("BFLA", "GET /accounts/{id}/audit", None)], "SECURE")
                    self.assertEqual(verdicts[("BROKEN_AUTH", "GET /team/payroll", None)], "SECURE")

    def test_non_401_credential_rejection_records_flag_and_missing_baseline(self) -> None:
        cases = {
            "200 code 401": (UNAUTHORIZED, (200, {"code": 401, "message": "token expired"})),
            "200 bare code 401": (UNAUTHORIZED, (200, {"code": 401})),
            "200 code 401 Access denied": (UNAUTHORIZED, (200, {"code": 401, "message": "Access denied"})),
            "403 token expired": (UNAUTHORIZED, (403, {"error": "Token expired"})),
            "403 invalid token": (DRF_NOT_AUTHENTICATED, (403, {"message": "invalid token"})),
            "403 token revoked": (UNAUTHORIZED, (403, {"error": "Token has been revoked"})),
            "403 expired credentials": (UNAUTHORIZED, (403, {"detail": "Expired credentials"})),
            "403 unauthenticated": (UNAUTHORIZED, (403, {"error": "Unauthenticated"})),
        }
        for label, (anonymous, rejected) in cases.items():
            for bopla in (False, True):
                with self.subTest(case=label, bopla=bopla):
                    self.anonymous_answer = anonymous
                    self.rejected = {"visitor": rejected, "viewer": rejected}
                    code, output, report = self.scan(bopla=bopla)
                    self.assertIn(code, (0, 1), output)
                    expected = set(CREDENTIAL_DEPENDENT) | ({("BOPLA", "GET /team/payroll")} if bopla else set())
                    found = set()
                    for record in report["results"]:
                        key = (record["check"], record["endpoint"])
                        decision = (record.get("evidence") or {}).get("decision_evidence") or {}
                        if key in CREDENTIAL_DEPENDENT or (
                            key == ("BOPLA", "GET /team/payroll") and decision.get("subject_identity") == "visitor"
                        ):
                            found.add(key)
                            self.assertEqual(record["verdict"], "INCONCLUSIVE", record["reason"])
                            self.assertEqual(record["evidence"]["reason_category"], "missing_baseline")
                            self.assertIs(decision.get("subject_denied_with_401"), True)
                            self.assertNotIn("subject_denial_same_as_anonymous", decision)
                            self.assertIn("accepted_credential_baseline", decision["missing_evidence"])
                    self.assertEqual(found, expected)

    def test_records_say_the_credential_was_not_shown_accepted(self) -> None:
        self.rejected = {"visitor": UNAUTHORIZED, "viewer": UNAUTHORIZED}
        code, output, report = self.scan()
        self.assertIn(code, (0, 1), output)
        dependent = [r for r in report["results"] if (r["check"], r["endpoint"]) in CREDENTIAL_DEPENDENT]
        self.assertEqual({(r["check"], r["endpoint"]) for r in dependent}, CREDENTIAL_DEPENDENT)
        for record in dependent:
            with self.subTest(record=(record["check"], record["endpoint"])):
                self.assertEqual(record["verdict"], "INCONCLUSIVE")
                self.assertEqual(record["evidence"]["reason_category"], "missing_baseline")
                decision = record["evidence"]["decision_evidence"]
                self.assertIs(decision["subject_denied_with_401"], True)
                self.assertIn("accepted_credential_baseline", decision["missing_evidence"])
                self.assertIn("401", record["reason"])


class AcceptedCredentialTests(CredentialScan):
    """No change where the denial shows an authorization decision."""

    def test_forbidden_visitor_and_role_still_conclude_secure(self) -> None:
        for bopla in (False, True):
            with self.subTest(bopla=bopla):
                code, output, report = self.scan(bopla=bopla)
                self.assertEqual(code, 0, output)
                verdicts = self.verdicts(report)
                for check, endpoint in CREDENTIAL_DEPENDENT:
                    self.assertEqual(verdicts[(check, endpoint, None)], "SECURE", (check, endpoint))
                self.assertEqual(verdicts[("BOLA", "GET /users/{id}", None)], "SECURE")
                if bopla:
                    self.assertEqual(verdicts[("BOPLA", "GET /users/{id}", "visitor")], "SECURE")
                    self.assertEqual(verdicts[("BOPLA", "GET /team/payroll", "visitor")], "SECURE")

    def test_different_denials_with_the_same_status_still_conclude_secure(self) -> None:
        # Both receive 403, but the forbidden Visitor's denial differs from Anonymous's "not authenticated".
        self.anonymous_answer = DRF_NOT_AUTHENTICATED
        self.forbidden_answer = FORBIDDEN
        code, output, report = self.scan()
        self.assertEqual(code, 0, output)
        verdicts = self.verdicts(report)
        for check, endpoint in CREDENTIAL_DEPENDENT:
            self.assertEqual(verdicts[(check, endpoint, None)], "SECURE", (check, endpoint))

    def test_a_401_is_inconclusive_whatever_the_own_resource_baseline_shows(self) -> None:
        # The Visitor's own object is served, but its request for another account's object gets 401: an API
        # answering authorization denials with 401, a token rejected only for that request (not yet valid when
        # the cross-resource request was sent first), or an own-resource endpoint that checks no credential.
        cases = {"401 for another account's object": NOT_YOURS_401, "token expired": TOKEN_EXPIRED,
                 "unauthorized": UNAUTHORIZED}
        own_baseline_records = {("BOLA", "GET /users/{id}", None), ("BOLA", "GET /accounts/{id}/audit", None),
                                ("BFLA", "GET /accounts/{id}/audit", None)}
        for label, answer in cases.items():
            for bopla in (False, True):
                with self.subTest(case=label, bopla=bopla):
                    self.forbidden_answer = answer
                    code, output, report = self.scan(bopla=bopla)
                    self.assertIn(code, (0, 1), output)
                    self.assert_no_credential_dependent_secure(report)
                    expected = own_baseline_records | ({("BOPLA", "GET /users/{id}", "visitor")} if bopla else set())
                    found = set()
                    for record in report["results"]:
                        decision = (record.get("evidence") or {}).get("decision_evidence") or {}
                        key = (record["check"], record["endpoint"], decision.get("subject_identity"))
                        if key not in expected:
                            continue
                        found.add(key)
                        with self.subTest(record=key):
                            self.assertEqual(record["verdict"], "INCONCLUSIVE", record["reason"])
                            self.assertIs(decision["subject_denied_with_401"], True)
                            self.assertIn("accepted_credential_baseline", decision["missing_evidence"])
                            self.assertEqual(record["evidence"]["reason_category"], "missing_baseline")
                            if not bopla:  # the property privacy boundary omits reasons from the report
                                self.assertIn("401", record["reason"])
                    self.assertEqual(found, expected)

    def test_identical_generic_denials_are_inconclusive(self) -> None:
        # Anonymous and a forbidden Visitor receive the same 403: the Visitor's credential is not shown accepted.
        self.anonymous_answer = FORBIDDEN
        code, output, report = self.scan()
        self.assertIn(code, (0, 1), output)
        self.assert_no_credential_dependent_secure(report)
        record = next(r for r in report["results"] if (r["check"], r["endpoint"]) == ("BOLA", "GET /team/payroll"))
        self.assertIs(record["evidence"]["decision_evidence"]["subject_denial_same_as_anonymous"], True)
        verdicts = self.verdicts(report)
        self.assertEqual(verdicts[("BOLA", "GET /users/{id}", None)], "SECURE")
        # The Visitor's own audit log in the same batch shows its credential was accepted.
        self.assertEqual(verdicts[("BOLA", "GET /accounts/{id}/audit", None)], "SECURE")
        self.assertEqual(verdicts[("BFLA", "GET /accounts/{id}/audit", None)], "SECURE")

    def test_non_401_credential_rejection_is_inconclusive_with_own_resource_baseline(self) -> None:
        # T2: even when the Visitor's own-resource baseline succeeds, a cross-resource credential-rejection
        # response (JSON envelope code 401 or authentication-failure text on 403) must conclude INCONCLUSIVE.
        cases = {
            "200 code 401 token expired": (200, {"code": 401, "message": "token expired"}),
            "200 bare code 401": (200, {"code": 401}),
            "200 code 401 Access denied": (200, {"code": 401, "message": "Access denied"}),
            "403 invalid token": (403, {"message": "invalid token"}),
            "403 Token expired": (403, {"error": "Token expired"}),
            "403 DRF credentials not provided": DRF_NOT_AUTHENTICATED,
        }
        own_baseline_records = {
            ("BOLA", "GET /users/{id}", None),
            ("BOLA", "GET /accounts/{id}/audit", None),
            ("BFLA", "GET /accounts/{id}/audit", None),
        }
        for label, answer in cases.items():
            for bopla in (False, True):
                with self.subTest(case=label, bopla=bopla):
                    self.forbidden_answer = answer
                    code, output, report = self.scan(bopla=bopla)
                    self.assertIn(code, (0, 1), output)
                    self.assert_no_credential_dependent_secure(report)
                    expected = own_baseline_records | (
                        {("BOPLA", "GET /users/{id}", "visitor")} if bopla else set()
                    )
                    found = set()
                    for record in report["results"]:
                        decision = (record.get("evidence") or {}).get("decision_evidence") or {}
                        key = (record["check"], record["endpoint"], decision.get("subject_identity"))
                        if key not in expected:
                            continue
                        found.add(key)
                        with self.subTest(record=key):
                            self.assertEqual(record["verdict"], "INCONCLUSIVE", record["reason"])
                            self.assertIs(decision.get("subject_denied_with_401"), True)
                            self.assertIn("accepted_credential_baseline", decision["missing_evidence"])
                            self.assertEqual(record["evidence"]["reason_category"], "missing_baseline")
                    self.assertEqual(found, expected)

    def test_authorization_denials_distinct_from_anonymous_stay_secure(self) -> None:
        # T3: genuine authorization denials that differ from Anonymous must continue to conclude SECURE.
        cases = {
            "403 Forbidden (anon 401)": (UNAUTHORIZED, FORBIDDEN),
            "403 Forbidden (anon DRF 403)": (DRF_NOT_AUTHENTICATED, FORBIDDEN),
            "200 code 403 bare envelope": (UNAUTHORIZED, (200, {"code": 403})),
            "200 code 403 Forbidden (anon 200 code 401)": (
                (200, {"code": 401, "message": "token missing"}),
                (200, {"code": 403, "message": "Forbidden"}),
            ),
            "403 insufficient permissions (anon 401)": (UNAUTHORIZED, (403, {"message": "insufficient permissions"})),
            "403 insufficient permissions (anon DRF 403)": (
                DRF_NOT_AUTHENTICATED,
                (403, {"detail": "Insufficient permissions"}),
            ),
            "403 Access denied": (UNAUTHORIZED, (403, {"error": "Access denied"})),
            "403 not authorized to access resource": (
                DRF_NOT_AUTHENTICATED,
                (403, {"detail": "You do not have permission to access this resource."}),
            ),
        }
        for label, (anonymous, forbidden) in cases.items():
            for bopla in (False, True):
                with self.subTest(case=label, bopla=bopla):
                    self.anonymous_answer = anonymous
                    self.forbidden_answer = forbidden
                    code, output, report = self.scan(bopla=bopla)
                    self.assertEqual(code, 0, output)
                    verdicts = self.verdicts(report)
                    for check, endpoint in CREDENTIAL_DEPENDENT:
                        self.assertEqual(verdicts[(check, endpoint, None)], "SECURE", (check, endpoint))
                    self.assertEqual(verdicts[("BOLA", "GET /users/{id}", None)], "SECURE")
                    if bopla:
                        self.assertEqual(verdicts[("BOPLA", "GET /users/{id}", "visitor")], "SECURE")
                        self.assertEqual(verdicts[("BOPLA", "GET /team/payroll", "visitor")], "SECURE")


class RequestOrderTests(CredentialScan):
    """F-03: in a batch the Visitor's cross-resource request precedes its own-resource baseline."""

    def test_the_cross_resource_request_is_sent_before_the_own_resource_baseline(self) -> None:
        bola = {"GET /users/{id}": BOLA["GET /users/{id}"]}
        code, output, report = self.scan(bola=bola)
        self.assertEqual(code, 0, output)
        names = {token: name for name, token in TOKENS.items()}
        batch = [(names.get(item["auth"], "anonymous") if item["auth"] else "anonymous", item["path"])
                 for item in self.seen if item["path"].startswith("/users/")]
        self.assertEqual(batch[:4], [("owner", "/users/1001"), ("visitor", "/users/1001"),
                                     ("anonymous", "/users/1001"), ("visitor", "/users/1002")])

    def test_a_credential_expiring_between_the_two_visitor_requests_is_inconclusive(self) -> None:
        # Accepted (and forbidden) for the cross-resource request, rejected for the own-resource baseline after it.
        bola = {"GET /users/{id}": BOLA["GET /users/{id}"]}
        visitor_requests = []
        answer = self.answer

        def expiring(path: str, auth: Optional[str]) -> Tuple[int, Dict[str, Any]]:
            if auth == TOKENS["visitor"] and path.startswith("/users/"):
                visitor_requests.append(path)
                if len(visitor_requests) > 1:
                    return TOKEN_EXPIRED
            return answer(path, auth)

        self.answer = expiring  # type: ignore[method-assign]
        code, output, report = self.scan(bola=bola)
        self.assertIn(code, (0, 1), output)
        self.assertEqual(visitor_requests[:2], ["/users/1001", "/users/1002"])
        record = next(r for r in report["results"] if (r["check"], r["endpoint"]) == ("BOLA", "GET /users/{id}"))
        self.assertEqual(record["verdict"], "INCONCLUSIVE", record["reason"])
        self.assertIn("visitor_self_baseline", record["evidence"]["decision_evidence"]["missing_evidence"])


class RequestOrderDocumentationTests(unittest.TestCase):
    """The documents state the order the auditor sends a batch in and that a 401 is never excused."""

    @staticmethod
    def read(name: str) -> str:
        return " ".join((Path(__file__).resolve().parents[1] / name).read_text(encoding="utf-8").split())

    def test_the_documents_match_the_request_order_and_the_401_rule(self) -> None:
        configuration = self.read("docs/configuration.zh-CN.md")
        configuration_en = self.read("docs/configuration.md")
        policy = self.read("docs/read-only-request-policy.md")
        changelog = self.read("CHANGELOG.md").split("## 2.7.1")[0]
        self.assertNotIn("自有资源基线之后才失效", configuration)
        self.assertNotIn("expires after its own-resource baseline", policy)
        self.assertIn("Owner、Visitor 跨资源请求、Anonymous、Visitor 自有资源基线", configuration)
        self.assertIn("Owner, the Visitor's cross-resource request, Anonymous, the Visitor's own-resource baseline",
                      policy)
        self.assertIn("跨资源请求得到 401 时，无论自有资源基线如何都记为 `INCONCLUSIVE`", configuration)
        self.assertIn("Owner, the Visitor's cross-resource request, Anonymous, the Visitor's own-resource baseline",
                      configuration_en)
        self.assertIn("with 401 is `INCONCLUSIVE` (`subject_denied_with_401`) whatever its own-resource baseline shows",
                      configuration_en)
        self.assertIn("answered with 401 is INCONCLUSIVE whatever its own-resource baseline shows", policy)
        self.assertNotIn("object BOLA and field rules with a Visitor own-resource baseline are unchanged", changelog)
        self.assertIn("answered with 401 is INCONCLUSIVE whatever its own-resource baseline shows", changelog)


class PrivacyBoundaryTests(CredentialScan):
    """The property privacy boundary omits reasons and responses, never the credential flags."""

    def sanitized_payroll_records(self, report: Dict[str, Any]) -> List[Dict[str, Any]]:
        # GET /team/payroll has a property policy and no Visitor own-resource baseline.
        records = [r for r in report["results"] if r["endpoint"] == "GET /team/payroll"
                   and (r["check"] == "BOLA" or ((r["evidence"].get("decision_evidence") or {})
                                                 .get("subject_identity") == "visitor"))]
        self.assertEqual({r["check"] for r in records}, {"BOLA", "BOPLA"})
        for record in records:
            self.assertEqual(record["reason"], "Property privacy boundary: response details omitted")
            self.assertEqual(record["verdict"], "INCONCLUSIVE")
        return records

    def test_sanitized_records_keep_the_401_flag(self) -> None:
        self.rejected = {"visitor": TOKEN_EXPIRED, "viewer": TOKEN_EXPIRED}
        code, output, report = self.scan(bopla=True)
        self.assertIn(code, (0, 1), output)
        for record in self.sanitized_payroll_records(report):
            with self.subTest(check=record["check"]):
                decision = record["evidence"]["decision_evidence"]
                self.assertIs(decision["subject_denied_with_401"], True)
                self.assertNotIn("subject_denial_same_as_anonymous", decision)
                self.assertIn("accepted_credential_baseline", decision["missing_evidence"])

    def test_sanitized_records_keep_the_same_denial_flag(self) -> None:
        self.anonymous_answer = DRF_NOT_AUTHENTICATED
        self.rejected = {"visitor": DRF_NOT_AUTHENTICATED, "viewer": DRF_NOT_AUTHENTICATED}
        code, output, report = self.scan(bopla=True)
        self.assertIn(code, (0, 1), output)
        for record in self.sanitized_payroll_records(report):
            with self.subTest(check=record["check"]):
                decision = record["evidence"]["decision_evidence"]
                self.assertIs(decision["subject_denial_same_as_anonymous"], True)
                self.assertNotIn("subject_denied_with_401", decision)
                self.assertIn("accepted_credential_baseline", decision["missing_evidence"])


class PerRequestTracingTests(CredentialScan):
    """F-02: a denial that differs from Anonymous's only in per-request tracing members is the same denial."""

    def assert_same_denial_records(self, report: Dict[str, Any], *, bopla: bool) -> None:
        self.assert_no_credential_dependent_secure(report)
        expected = set(CREDENTIAL_DEPENDENT) | ({("BOPLA", "GET /team/payroll")} if bopla else set())
        found = set()
        for record in report["results"]:
            key = (record["check"], record["endpoint"])
            decision = (record.get("evidence") or {}).get("decision_evidence") or {}
            if key in CREDENTIAL_DEPENDENT or (key == ("BOPLA", "GET /team/payroll")
                                               and decision.get("subject_identity") == "visitor"):
                found.add(key)
                with self.subTest(record=key):
                    self.assertEqual(record["verdict"], "INCONCLUSIVE", record["reason"])
                    self.assertIs(decision["subject_denial_same_as_anonymous"], True)
                    self.assertIn("accepted_credential_baseline", decision["missing_evidence"])
        self.assertEqual(found, expected)

    def test_rejected_credentials_with_traced_denials_never_conclude_secure(self) -> None:
        for label, (tracing, unauthenticated, _forbidden) in TRACED_DENIALS.items():
            for bopla in (False, True):
                with self.subTest(case=label, bopla=bopla):
                    self.tracing, self.traced = tracing, 0
                    self.anonymous_answer = unauthenticated
                    self.rejected = {"visitor": unauthenticated, "viewer": unauthenticated}
                    code, output, report = self.scan(bopla=bopla)
                    self.assertIn(code, (0, 1), output)
                    self.assertGreater(self.traced, 4)  # every denial carried its own tracing value
                    self.assert_same_denial_records(report, bopla=bopla)
                    verdicts = self.verdicts(report)
                    self.assertEqual(verdicts[("BROKEN_AUTH", "GET /team/payroll", None)], "SECURE")

    def test_traced_not_found_denials(self) -> None:
        # not_found_is_denial: Anonymous and the rejected credential both get the same 404 with a request id.
        bola = {key: dict(policy, not_found_is_denial=True) for key, policy in BOLA.items()}
        not_found = (404, {"error": "Not found"})
        self.tracing = drf_request_id
        self.anonymous_answer = not_found
        self.rejected = {"visitor": not_found, "viewer": not_found}
        code, output, report = self.scan(bola=bola)
        self.assertIn(code, (0, 1), output)
        self.assert_same_denial_records(report, bopla=False)

    def test_forbidden_identities_with_traced_denials_still_conclude_secure(self) -> None:
        for label, (tracing, unauthenticated, forbidden) in TRACED_DENIALS.items():
            for bopla in (False, True):
                with self.subTest(case=label, bopla=bopla):
                    self.tracing, self.traced = tracing, 0
                    self.anonymous_answer = unauthenticated
                    self.forbidden_answer = forbidden
                    code, output, report = self.scan(bopla=bopla)
                    self.assertEqual(code, 0, output)
                    verdicts = self.verdicts(report)
                    for check, endpoint in CREDENTIAL_DEPENDENT:
                        self.assertEqual(verdicts[(check, endpoint, None)], "SECURE", (check, endpoint))
                    if bopla:
                        self.assertEqual(verdicts[("BOPLA", "GET /team/payroll", "visitor")], "SECURE")
        bola = {key: dict(policy, not_found_is_denial=True) for key, policy in BOLA.items()}
        self.tracing = drf_request_id
        self.anonymous_answer = (404, {"error": "Not found"})
        self.forbidden_answer = (404, {"error": "Record not found"})
        code, output, report = self.scan(bola=bola)
        self.assertEqual(code, 0, output)
        verdicts = self.verdicts(report)
        for check, endpoint in CREDENTIAL_DEPENDENT:
            self.assertEqual(verdicts[(check, endpoint, None)], "SECURE", (check, endpoint))


class SameDenialTests(unittest.TestCase):
    """AuthorizationEvidence.unaccepted_credential ignores only clean per-request tracing members."""

    @staticmethod
    def result(status: int, body: Any) -> HTTPResult:
        raw = body if isinstance(body, str) else json.dumps(body)
        return HTTPResult(status=status, body=raw, headers={"Content-Type": "application/json"})

    def test_denials_differing_only_in_tracing_are_the_same(self) -> None:
        cases = {
            label: (self.result(answer[0], tracing(answer[1], 1)), self.result(answer[0], tracing(answer[1], 2)))
            for label, (tracing, answer, _forbidden) in TRACED_DENIALS.items()
        }
        cases["404 with request_id"] = (self.result(404, {"error": "Not found", "request_id": "a1"}),
                                        self.result(404, {"error": "Not found", "request_id": "b2"}))
        cases["key order and spacing"] = (self.result(403, '{"error": "Forbidden", "trace_id": "abc123"}'),
                                          self.result(403, '{ "trace_id" : "def456",\n  "error" : "Forbidden" }'))
        cases["tracing on one side only"] = (self.result(403, {"error": "Forbidden"}),
                                             self.result(403, {"error": "Forbidden", "traceid": "abc123"}))
        cases["identical text"] = (self.result(403, "Forbidden"), self.result(403, "Forbidden"))
        # A clean denial may leave a tracing member empty; it is still only a tracing member.
        cases["null tracing value"] = (self.result(403, {"error": "Forbidden", "request_id": None}),
                                       self.result(403, {"error": "Forbidden", "request_id": "req-2"}))
        cases["empty tracing value"] = (self.result(403, {"error": "Forbidden", "meta": {"trace_id": ""}}),
                                        self.result(403, {"error": "Forbidden", "meta": {"trace_id": "abc123"}}))
        cases["problem details null tracing"] = (
            self.result(403, {"type": "about:blank", "title": "Forbidden", "status": 403, "traceId": None}),
            self.result(403, {"type": "about:blank", "title": "Forbidden", "status": 403, "traceId": ""}),
        )
        for label, (subject, anonymous) in cases.items():
            with self.subTest(case=label):
                if label != "identical text":
                    self.assertNotEqual(subject.body, anonymous.body)
                self.assertEqual(AuthorizationEvidence.unaccepted_credential(subject, anonymous),
                                 ("subject_denial_same_as_anonymous", CREDENTIAL_NOT_SHOWN_REASON))

    def test_other_differences_are_different_denials(self) -> None:
        cases = {
            "another message": (self.result(403, {"detail": "You do not have permission to access this resource.",
                                                  "request_id": "req-1"}),
                                self.result(403, {"detail": "Authentication credentials were not provided.",
                                                  "request_id": "req-2"})),
            "another status": (self.result(403, {"error": "Forbidden", "request_id": "1"}),
                               self.result(404, {"error": "Forbidden", "request_id": "2"})),
            "an extra member": (self.result(403, {"error": "Forbidden", "request_id": "1", "user": "1002"}),
                                self.result(403, {"error": "Forbidden", "request_id": "2"})),
            # Prose under a tracing key is no tracing value and is compared like any other member.
            "prose under a tracing key": (self.result(403, {"error": "Forbidden", "request_id": "see the account 1002"}),
                                          self.result(403, {"error": "Forbidden", "request_id": "req-2"})),
            "a nested tracing value that is an object": (
                self.result(403, {"error": {"code": 403, "message": "Forbidden", "trace_id": {"user": "1002"}}}),
                self.result(403, {"error": {"code": 403, "message": "Forbidden", "trace_id": "abc"}})),
            # Only clean denials are normalized: anything else must match exactly.
            "not a clean denial": (self.result(403, {"account": "1002", "request_id": "1"}),
                                   self.result(403, {"account": "1002", "request_id": "2"})),
            "different text": (self.result(403, "Forbidden (request 1)"), self.result(403, "Forbidden (request 2)")),
        }
        for label, (subject, anonymous) in cases.items():
            with self.subTest(case=label):
                self.assertFalse(AuthorizationEvidence.same_denial(subject, anonymous))
                self.assertIsNone(AuthorizationEvidence.unaccepted_credential(subject, anonymous))
        # Direct same_denial() check on the original unswapped DRF pair (where unaccepted_credential
        # returns subject_denied_with_401 because the subject message itself signals credential rejection).
        self.assertFalse(AuthorizationEvidence.same_denial(
            self.result(403, {"detail": "Authentication credentials were not provided.", "request_id": "req-1"}),
            self.result(403, {"detail": "You do not have permission to access this resource.", "request_id": "req-2"}),
        ))
        self.assertIsNone(AuthorizationEvidence.unaccepted_credential(self.result(403, {"error": "Forbidden"}), None))

    def test_without_tracing_removes_only_tracing_values(self) -> None:
        data = {
            "error": {"code": 403, "message": "Forbidden", "requestId": "a1-b2", "trace_id": {"user": "1002"}},
            "meta": {"timestamp": 1796100000000, "request_id": None, "traceid": ""},
            "timestamp": "see the account 1002",
            "errors": [{"message": "Forbidden", "traceId": "00-abc-01"}],
            "detail": "Forbidden",
        }
        self.assertEqual(ResponseDiffEngine.without_tracing(data), {
            "error": {"code": 403, "message": "Forbidden", "trace_id": {"user": "1002"}},
            "meta": {},
            "timestamp": "see the account 1002",  # prose under a tracing key is no tracing value
            "errors": [{"message": "Forbidden"}],
            "detail": "Forbidden",
        })
        self.assertEqual(ResponseDiffEngine.without_tracing("Forbidden"), "Forbidden")


class EvaluatorTests(unittest.TestCase):
    @staticmethod
    def result(answer: Tuple[int, Dict[str, Any]]) -> HTTPResult:
        return HTTPResult(status=answer[0], body=json.dumps(answer[1]), headers={"Content-Type": "application/json"})

    def test_collection_and_function_level_decisions(self) -> None:
        owner, anonymous = self.result((200, PAYROLL)), self.result(UNAUTHORIZED)
        role_policy = {"required_role": "administrator", "owner_role": "administrator", "visitor_role": "user"}
        cases = {
            "forbidden": (FORBIDDEN, Verdict.SECURE, None),
            "401": (UNAUTHORIZED, Verdict.INCONCLUSIVE, "subject_denied_with_401"),
            "401 with its own body": (TOKEN_EXPIRED, Verdict.INCONCLUSIVE, "subject_denied_with_401"),
        }
        for label, (answer, expected, flag) in cases.items():
            with self.subTest(case=label):
                decisions = [
                    AuthorizationEvidence.evaluate_collection(owner, self.result(answer), anonymous,
                                                              policy={"private_data_paths": ["ssn"]}),
                    AuthorizationEvidence.evaluate_bfla(owner, self.result(answer), anonymous,
                                                        role_policy=role_policy, private_data_paths=["ssn"]),
                ]
                for decision in decisions:
                    self.assertEqual(decision["verdict"], expected, decision["reason"])
                    if flag:
                        self.assertIs(decision["evidence"][flag], True)
                        self.assertIn("accepted_credential_baseline", decision["evidence"]["missing_evidence"])
        same = AuthorizationEvidence.evaluate_collection(owner, self.result(FORBIDDEN), self.result(FORBIDDEN),
                                                         policy={"private_data_paths": ["ssn"]})
        self.assertEqual(same["verdict"], Verdict.INCONCLUSIVE)
        self.assertIs(same["evidence"]["subject_denial_same_as_anonymous"], True)

    def test_an_accepted_credential_excuses_only_a_denial_that_is_not_401(self) -> None:
        owner = self.result((200, PAYROLL))
        role_policy = {"required_role": "administrator", "owner_role": "administrator", "visitor_role": "user"}
        cases = {
            "401": (UNAUTHORIZED, UNAUTHORIZED, Verdict.INCONCLUSIVE),
            "401 with its own body": (TOKEN_EXPIRED, UNAUTHORIZED, Verdict.INCONCLUSIVE),
            "401 to the cross-resource request only": (NOT_YOURS_401, FORBIDDEN, Verdict.INCONCLUSIVE),
            "200 code 401 envelope": ((200, {"code": 401, "message": "token expired"}), UNAUTHORIZED, Verdict.INCONCLUSIVE),
            "403 invalid token": ((403, {"message": "invalid token"}), UNAUTHORIZED, Verdict.INCONCLUSIVE),
            "the same 403 as Anonymous": (FORBIDDEN, FORBIDDEN, Verdict.SECURE),
            "200 code 403": ((200, {"code": 403}), UNAUTHORIZED, Verdict.SECURE),
            "403 insufficient permissions": ((403, {"message": "insufficient permissions"}), UNAUTHORIZED, Verdict.SECURE),
        }
        for label, (answer, anonymous_answer, expected) in cases.items():
            with self.subTest(case=label):
                anonymous = self.result(anonymous_answer)
                decisions = [
                    AuthorizationEvidence.evaluate_collection(owner, self.result(answer), anonymous,
                                                              policy={"private_data_paths": ["ssn"]},
                                                              credential_accepted=True),
                    AuthorizationEvidence.evaluate_bfla(owner, self.result(answer), anonymous, role_policy=role_policy,
                                                        private_data_paths=["ssn"], credential_accepted=True),
                ]
                for decision in decisions:
                    self.assertEqual(decision["verdict"], expected, decision["reason"])
                    if expected == Verdict.INCONCLUSIVE:
                        self.assertIs(decision["evidence"]["subject_denied_with_401"], True)
                        self.assertNotIn("subject_denial_same_as_anonymous", decision["evidence"])
                self.assertEqual(
                    AuthorizationEvidence.unaccepted_credential(self.result(answer), anonymous, credential_accepted=True)
                    is None, expected == Verdict.SECURE)

    def test_object_bola_with_a_valid_own_resource_baseline(self) -> None:
        owner, own = (200, json.dumps(OWNER_DATA)), (200, json.dumps(VISITOR_DATA))
        for label, answer, anonymous_answer, expected in (
            ("401 to the cross-resource request", NOT_YOURS_401, UNAUTHORIZED, "INCONCLUSIVE"),
            ("token expired for the cross-resource request", TOKEN_EXPIRED, UNAUTHORIZED, "INCONCLUSIVE"),
            ("200 code 401 envelope for the cross-resource request",
             (200, {"code": 401, "message": "token expired"}), UNAUTHORIZED, "INCONCLUSIVE"),
            ("403 invalid token for the cross-resource request",
             (403, {"message": "invalid token"}), UNAUTHORIZED, "INCONCLUSIVE"),
            ("forbidden", FORBIDDEN, UNAUTHORIZED, "SECURE_ENFORCED"),
            ("200 code 403", (200, {"code": 403}), UNAUTHORIZED, "SECURE_ENFORCED"),
            ("403 insufficient permissions",
             (403, {"message": "insufficient permissions"}), UNAUTHORIZED, "SECURE_ENFORCED"),
            ("the same 403 as Anonymous", FORBIDDEN, FORBIDDEN, "SECURE_ENFORCED"),
        ):
            with self.subTest(case=label):
                decision = ResponseDiffEngine.evaluate_bola(
                    owner, (answer[0], json.dumps(answer[1])), (anonymous_answer[0], json.dumps(anonymous_answer[1])),
                    visitor_self=own, requires_auth=True, resource_id_paths=["id"])
                self.assertEqual(decision["verdict"], expected, decision["reason"])
                evidence = decision["evidence"]
                if expected == "INCONCLUSIVE":
                    self.assertIs(evidence["subject_denied_with_401"], True)
                    self.assertIn("accepted_credential_baseline", evidence["missing_evidence"])
                    self.assertIn("401", decision["reason"])
                else:
                    self.assertNotIn("subject_denied_with_401", evidence)

    def test_exposure_is_still_confirmed(self) -> None:
        owner, anonymous = self.result((200, PAYROLL)), self.result(UNAUTHORIZED)
        decision = AuthorizationEvidence.evaluate_collection(owner, self.result((200, PAYROLL)), anonymous,
                                                             policy={"private_data_paths": ["ssn"]})
        self.assertEqual(decision["verdict"], Verdict.CONFIRMED)

    def test_bopla_visitor_rule(self) -> None:
        policy = BOPLA["GET /team/payroll"]
        field = policy["fields"][0]
        owner = self.result((200, PAYROLL))
        anonymous = self.result(UNAUTHORIZED)

        def evaluate(answer: Tuple[int, Dict[str, Any]], visitor_self: Optional[HTTPResult] = None) -> Dict[str, Any]:
            return BOPLAEvidence.evaluate(owner, self.result(answer), policy=policy, field=field, identity="visitor",
                                          visitor_self=visitor_self, anonymous=anonymous)

        self.assertEqual(evaluate(FORBIDDEN)["verdict"], Verdict.SECURE)
        self.assertEqual(evaluate(UNAUTHORIZED)["verdict"], Verdict.INCONCLUSIVE)
        self.assertEqual(evaluate(TOKEN_EXPIRED)["verdict"], Verdict.INCONCLUSIVE)
        own = self.result((200, {"id": "1002", "ssn": "ssn-visitor-payroll-1002"}))
        # A valid own-resource baseline does not excuse a 401 or explicit credential rejection for the Owner's field.
        for answer in (
            NOT_YOURS_401,
            TOKEN_EXPIRED,
            (200, {"code": 401, "message": "token expired"}),
            (403, {"message": "invalid token"}),
        ):
            decision = evaluate(answer, visitor_self=own)
            self.assertEqual(decision["verdict"], Verdict.INCONCLUSIVE, decision["reason"])
            self.assertIs(decision["evidence"]["subject_denied_with_401"], True)
        self.assertEqual(evaluate(FORBIDDEN, visitor_self=own)["verdict"], Verdict.SECURE)
        # It does excuse the denial Anonymous received when that denial is not a 401.
        same = BOPLAEvidence.evaluate(owner, self.result(FORBIDDEN), policy=policy, field=field, identity="visitor",
                                      visitor_self=own, anonymous=self.result(FORBIDDEN))
        self.assertEqual(same["verdict"], Verdict.SECURE, same["reason"])
        # Without a Visitor self baseline, missing, failed, truncated or non-baseline Anonymous controls
        # cannot distinguish the Visitor's denial from an unauthenticated rejection.
        broken_controls = (
            None,
            HTTPResult(0, "", error="ConnectionResetError: reset"),
            HTTPResult(403, '{"error":"Forbidden"', truncated=True),
            HTTPResult(403, '{"error":"Forbidden"}', headers={"Content-Range": "bytes 0-10/21"}),
            HTTPResult(401, '{"error":"Unauthorized","error":"duplicate"}'),
            HTTPResult(500, '{"error":"Internal Server Error"}'),
        )
        for bad_anon in broken_controls:
            with self.subTest(bad_anon=bad_anon):
                uncontrolled = BOPLAEvidence.evaluate(
                    owner, self.result(FORBIDDEN), policy=policy, field=field, identity="visitor",
                    visitor_self=None, anonymous=bad_anon,
                )
                self.assertEqual(uncontrolled["verdict"], Verdict.INCONCLUSIVE)
                self.assertFalse(uncontrolled["evidence"]["comparison_valid"])
                self.assertIn("accepted_credential_baseline", uncontrolled["evidence"]["missing_evidence"])
                for rejected_label, rejected_answer in (
                    ("403 Token expired", (403, {"error": "Token expired"})),
                    ("200 bare code 401", (200, {"code": 401})),
                    ("200 code 401 token expired", (200, {"code": 401, "message": "token expired"})),
                ):
                    with self.subTest(rejected=rejected_label):
                        cred_rejected = BOPLAEvidence.evaluate(
                            owner, self.result(rejected_answer), policy=policy, field=field, identity="visitor",
                            visitor_self=None, anonymous=bad_anon,
                        )
                        self.assertEqual(cred_rejected["verdict"], Verdict.INCONCLUSIVE, cred_rejected["reason"])
                        self.assertIs(cred_rejected["evidence"].get("subject_denied_with_401"), True)
                        self.assertTrue(cred_rejected["evidence"]["comparison_valid"])
                        self.assertIn("accepted_credential_baseline", cred_rejected["evidence"]["missing_evidence"])
                with_self = BOPLAEvidence.evaluate(
                    owner, self.result(FORBIDDEN), policy=policy, field=field, identity="visitor",
                    visitor_self=own, anonymous=bad_anon,
                )
                self.assertEqual(with_self["verdict"], Verdict.SECURE)

    def test_auditor_bopla_visitor_tracks_anonymous_dependency_without_self_baseline(self) -> None:
        from unittest.mock import patch
        from granttrace.auditor import APISentinelAuditor

        folder = Path(tempfile.mkdtemp(prefix="gt-bopla-anon-dep-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, ignore_errors=True))
        spec_path = folder / "spec.json"
        spec_path.write_text(json.dumps(SPEC), encoding="utf-8")
        identities = {
            "owner": {"id": "1001", "token": "Bearer owner-tok", "role": "administrator"},
            "visitor": {"id": "1001", "token": "Bearer visitor-tok", "role": "user"},
            "anonymous": {},
        }
        for mode in ("conn_err", "truncated", "http_500", "refused"):
            with self.subTest(mode=mode):
                auditor = APISentinelAuditor(
                    str(spec_path), "http://127.0.0.1:18080", request_delay=0,
                    identities_config=identities, allow_http=True,
                    bola_config={"GET /team/payroll": BOLA["GET /team/payroll"]},
                    bopla_config=BOPLA,
                )

                def fake_http(method: str, url: str, data: Any = None, headers: Any = None,
                              identity_name: str = "anonymous", **_: Any) -> HTTPResult:
                    if identity_name == "owner":
                        return self.result((200, PAYROLL))
                    if identity_name == "visitor":
                        return self.result(FORBIDDEN)
                    if mode == "conn_err":
                        return HTTPResult(0, "", error="ConnectionResetError: reset")
                    if mode == "truncated":
                        return HTTPResult(403, '{"error":"Forbidden"', truncated=True)
                    if mode == "refused":
                        refusal = {"policy_layer": "transport_request", "safety_signal": "method_override",
                                   "safety_reason": "blocked"}
                        return HTTPResult(0, "", error="blocked", refusal=refusal)
                    return HTTPResult(500, '{"error":"Internal Server Error"}')

                with patch.object(auditor, "_http_request", side_effect=fake_http):
                    auditor.run()
                visitor_bopla = next(
                    r for r in auditor.results
                    if r["check"] == "BOPLA"
                    and r["evidence"]["decision_evidence"].get("subject_identity") == "visitor"
                )
                self.assertEqual(visitor_bopla["verdict"], "INCONCLUSIVE")
                if mode == "refused":
                    self.assertIn("anonymous", visitor_bopla["evidence"].get("refused_observations", []))
                    self.assertEqual(visitor_bopla["evidence"].get("safety_refusals"), 1)


class ExpiredRoleGateTests(CredentialScan):
    """T4: an expired role credential with a non-401 rejection signal must fail the CI gate, not resolve a finding."""

    def answer(self, path: str, auth: Optional[str]) -> Tuple[int, Dict[str, Any]]:
        caller = next((name for name, token in TOKENS.items() if token == auth), None)
        if path == "/admin/settings" and caller == "viewer" and caller not in self.rejected:
            return 200, SETTINGS
        return super().answer(path, auth)

    def _scan_with_role_ids(self, report_name: str) -> Tuple[int, Path, Dict[str, Any]]:
        identities = copy.deepcopy(IDENTITIES)
        identities["roles"]["admin"]["id"] = "9001"
        identities["roles"]["viewer"]["id"] = "9002"
        config: Dict[str, Any] = {"identities": identities, "bola": BOLA}
        spec_path = self.folder / "spec.json"
        config_path = self.folder / "config.json"
        spec_path.write_text(json.dumps(SPEC), encoding="utf-8")
        config_path.write_text(json.dumps(config), encoding="utf-8")
        report_path = self.folder / report_name
        args = [
            "--spec", str(spec_path),
            "--config", str(config_path),
            "--target", self.target,
            "--delay", "0",
            "--export-json", str(report_path),
            "--output", str(self.folder / f"{report_name}.html"),
        ]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = api_sentinel.main(args)
        payload = json.loads(report_path.read_text(encoding="utf-8"))
        return code, report_path, payload

    def test_expired_role_soft401_and_403_fail_ci_gate_without_resolving(self) -> None:
        cases = {
            "soft401 envelope": (200, {"code": 401, "message": "token expired"}),
            "403 token expired": (403, {"error": "Token expired"}),
            "http401 control": (401, {"error": "Token expired"}),
        }
        key = "k3Y-Zx9Qw7Lm2Pv8Rt5Yh1Nc4Bd6Gf0Js3Ka"
        for label, rejection in cases.items():
            with self.subTest(case=label), patch.dict(os.environ, {"GRANTTRACE_COMPARISON_KEY": key}):
                self.rejected = {}
                code1, scan1_path, rep1 = self._scan_with_role_ids(f"scan1_{label.replace(' ', '_')}.json")
                self.assertEqual(code1, 0)
                verdicts1 = self.verdicts(rep1)
                self.assertEqual(verdicts1[("RBAC", "GET /admin/settings", None)], "CONFIRMED")

                self.rejected = {"viewer": rejection}
                code2, scan2_path, rep2 = self._scan_with_role_ids(f"scan2_{label.replace(' ', '_')}.json")
                self.assertEqual(code2, 0)
                verdicts2 = self.verdicts(rep2)
                self.assertEqual(verdicts2[("RBAC", "GET /admin/settings", None)], "INCONCLUSIVE")

                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    gate_rc = api_sentinel.main([
                        "diff", str(scan1_path), str(scan2_path),
                        "--fail-on-new", "--fail-on-coverage-decrease",
                    ])
                output = out.getvalue() + err.getvalue()
                self.assertEqual(gate_rc, 1, output)
                self.assertNotIn("RESOLVED", output)
                self.assertIn("NOT COMPARABLE", output)
                self.assertIn("0 resolved", output)


class VisitorDeniedCredentialRejectionTests(unittest.TestCase):
    """T5: unit coverage for _decide_visitor_denied and credential_rejected split between authn and authz."""

    @staticmethod
    def _decide(status_visitor: int, body_visitor: Any) -> Dict[str, Any]:
        raw = body_visitor if isinstance(body_visitor, str) else json.dumps(body_visitor)
        owner = ResponseDiffEngine.assess_response(200, json.dumps(OWNER_DATA))
        visitor = ResponseDiffEngine.assess_response(status_visitor, raw)
        anonymous = ResponseDiffEngine.assess_response(401, json.dumps({"error": "Unauthorized"}))
        self_assessment = ResponseDiffEngine.assess_response(200, json.dumps(VISITOR_DATA))
        owner_values = ResponseDiffEngine._meaningful_leaf_pairs(owner["data"])
        visitor_values = ResponseDiffEngine._meaningful_leaf_pairs(visitor["data"])
        anon_values = ResponseDiffEngine._meaningful_leaf_pairs(anonymous["data"])
        evidence, _ = ResponseDiffEngine._bola_decision_evidence(
            owner, visitor, anonymous, self_assessment, {"id"},
            owner_values, visitor_values, anon_values, raw, json.dumps({"error": "Unauthorized"}),
            expected_public=False, requires_auth=True,
        )
        return ResponseDiffEngine._decide_visitor_denied(
            visitor, anonymous, self_assessment, evidence, visitor_values, anon_values,
            status_visitor, raw,
        )

    def test_decide_visitor_denied_rejects_credential_rejection_signals(self) -> None:
        cases = {
            "HTTP 401": (401, {"error": "Token expired"}),
            "HTTP 200 code 401": (200, {"code": 401, "message": "token expired"}),
            "HTTP 200 nested string 401": (
                200,
                {"error": {"error_code": "401", "message": "Access denied"}},
            ),
            "HTTP 403 Token expired": (403, {"error": "Token expired"}),
            "HTTP 403 invalid token": (403, {"message": "invalid token"}),
            "HTTP 403 token revoked": (403, {"detail": "Access token has been revoked"}),
            "HTTP 403 expired credentials": (403, {"message": "Expired credentials"}),
            "HTTP 403 unauthenticated": (403, {"error": "Unauthenticated"}),
            "HTTP 403 plain text Token expired": (403, "Token expired"),
        }
        for label, (status, body) in cases.items():
            with self.subTest(case=label):
                decision = self._decide(status, body)
                self.assertEqual(decision["verdict"], "INCONCLUSIVE", decision["reason"])
                self.assertIs(decision["evidence"].get("subject_denied_with_401"), True)
                self.assertIn("accepted_credential_baseline", decision["evidence"]["missing_evidence"])

    def test_decide_visitor_denied_preserves_authorization_denials_as_secure(self) -> None:
        cases = {
            "HTTP 403 Forbidden": (403, {"error": "Forbidden"}),
            "HTTP 200 code 403": (200, {"code": 403}),
            "HTTP 200 code 403 Forbidden": (200, {"code": 403, "message": "Forbidden"}),
            "HTTP 403 insufficient permissions": (403, {"message": "insufficient permissions"}),
            "HTTP 403 access denied": (403, {"error": "Access denied"}),
            "HTTP 403 not authorized": (403, {"detail": "You do not have permission to access this resource."}),
            "HTTP 403 plain text Forbidden": (403, "Forbidden"),
        }
        for label, (status, body) in cases.items():
            with self.subTest(case=label):
                decision = self._decide(status, body)
                self.assertEqual(decision["verdict"], "SECURE_ENFORCED", decision["reason"])
                self.assertNotIn("subject_denied_with_401", decision["evidence"])

    def test_credential_rejected_predicate_and_pattern_split(self) -> None:
        self.assertTrue(hasattr(ResponseDiffEngine, "CREDENTIAL_REJECTION_PATTERNS"))
        self.assertTrue(hasattr(ResponseDiffEngine, "AUTHORIZATION_DENIAL_PATTERNS"))
        self.assertEqual(
            ResponseDiffEngine.AUTH_DENIAL_PATTERNS,
            ResponseDiffEngine.CREDENTIAL_REJECTION_PATTERNS + ResponseDiffEngine.AUTHORIZATION_DENIAL_PATTERNS,
        )
        for status, body in (
            (401, {"error": "Unauthorized"}),
            (200, {"code": 401, "message": "token expired"}),
            (200, {"error": {"status_code": "401"}}),
            (403, {"error": "Token expired"}),
            (403, {"message": "invalid token"}),
            (403, {"detail": "Authentication required"}),
            (403, {"detail": "Not authenticated"}),
            (403, {"detail": "Unauthenticated"}),
            (403, {"type": "about:blank", "title": "Authentication required", "status": 403}),
            (403, {"message": "令牌已过期"}),
        ):
            result = HTTPResult(status=status, body=json.dumps(body), headers={"Content-Type": "application/json"})
            with self.subTest(rejected=(status, body)):
                self.assertTrue(AuthorizationEvidence.credential_rejected(result))
        for status, body in (
            (403, {"error": "Forbidden"}),
            (200, {"code": 403}),
            (200, {"code": 403, "message": "Access denied"}),
            (403, {"message": "insufficient permissions"}),
            (403, {"detail": "You do not have permission to access this resource."}),
            (403, {"message": "权限不足"}),
            (200, {"id": "1001", "status": 401}),
        ):
            result = HTTPResult(status=status, body=json.dumps(body), headers={"Content-Type": "application/json"})
            with self.subTest(not_rejected=(status, body)):
                self.assertFalse(AuthorizationEvidence.credential_rejected(result))
        self.assertFalse(AuthorizationEvidence.credential_rejected(
            HTTPResult(status=403, body='{"error": "Token expired"}', truncated=True),
        ))
        self.assertFalse(ResponseDiffEngine.is_credential_rejection("invalid", "{}"))
        self.assertFalse(ResponseDiffEngine.is_credential_rejection(500, '{"error": "Token expired"}'))
        self.assertFalse(ResponseDiffEngine._is_authorization_denial_message(123))


if __name__ == "__main__":
    unittest.main()
