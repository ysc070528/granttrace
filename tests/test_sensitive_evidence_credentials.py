"""Issue #125: the scanner's own credentials never reach a report, with or without the opt-in.

``--include-sensitive-evidence`` keeps the business evidence a user asks to retain (response
values, personal data, ordinary query values). It does not disclose the credentials GrantTrace
itself was configured to send: tokens, HTTP Basic credentials, authentication headers (API key
schemes and ``auth_header_names``), session cookies, credential-named parameters, and values read
from environment references. A server may echo them in any shape, so every common encoding
(URL, form, JSON escape, base64, decoded HTTP Basic, JSON number) is checked in every output of
a real CLI scan: the HTML, JSON and SARIF reports, the console, and the outputs of ``granttrace
diff``. Every value here is a synthetic marker sent only to a loopback server started by the test.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, quote, quote_plus, urlsplit

from granttrace import cli
from granttrace.auditor import APISentinelAuditor
from granttrace.evidence import (REDACTED, body_sha256, evidence_body_sha256, redact_credentials, sanitize_body,
                           sanitize_evidence, sanitize_record, sanitize_text, sanitize_url)
from granttrace.models import HTTPResult, Verdict

ENV_TICKET = "GRANTTRACE_TEST_VISITOR_TICKET"
BASIC_USER, BASIC_PASSWORD = "visitor-user", "SYNTHETIC-basic-pass-3c7a9e1f"
OWNER_TOKEN = "Bearer SYNTHETIC-owner+bearer/9f3e1a7c55d2="
VISITOR_TOKEN = "Basic " + base64.b64encode(f"{BASIC_USER}:{BASIC_PASSWORD}".encode()).decode()
ADMIN_TOKEN = "Bearer SYNTHETIC-admin+bearer/7c1f9e3b2d48="
OWNER_KEY = "73190455128844213977"  # numeric: the API echoes it as a JSON number
VISITOR_KEY = "SYNTHETIC-visitor-apikey+0d3a/6b1c8e5"
ADMIN_KEY = "SYNTHETIC-admin-apikey+5e2b/1a9d7c3"
COOKIES = {"owner": "SYNTHETIC-owner-session-03e9a0d6", "visitor": "SYNTHETIC-visitor-session-13e9a0d6",
           "admin": "SYNTHETIC-admin-session-23e9a0d6"}
TICKETS = {"owner": "SYNTHETIC-owner-ticket-55aa77bb", "visitor": "SYNTHETIC-visitor-ticket-11dd33ee",
           "admin": "SYNTHETIC-admin-ticket-66bb88cc"}
QUERY_TOKEN = "SYNTHETIC-query-api-token-0b4f7a2c"
TOKENS = {"owner": OWNER_TOKEN, "visitor": VISITOR_TOKEN, "admin": ADMIN_TOKEN}
KEYS = {"owner": OWNER_KEY, "visitor": VISITOR_KEY, "admin": ADMIN_KEY}

# Business evidence the opt-in exists to keep (negative controls).
BUSINESS = ("TAXPRIVATE-7001-business", "business-note-7001-keep", "tenant-acme-eu-01",
            "business-export-row-keep", "alice.owner@example.test")


def scheme_less(value: str) -> str:
    return value.split(" ", 1)[1] if value.startswith(("Bearer ", "Basic ")) else value


CREDENTIALS = {
    **{f"{name} token": value for name, value in TOKENS.items()},
    **{f"{name} token without scheme": scheme_less(value) for name, value in TOKENS.items()},
    **{f"{name} API key": value for name, value in KEYS.items()},
    **{f"{name} session cookie": value for name, value in COOKIES.items()},
    **{f"{name} ticket header": value for name, value in TICKETS.items()},
    "credential-named query parameter": QUERY_TOKEN,
    "decoded HTTP Basic credentials": f"{BASIC_USER}:{BASIC_PASSWORD}",
    "decoded HTTP Basic password": BASIC_PASSWORD,
}


def encoded_forms(value: str) -> dict[str, str]:
    raw = value.encode("utf-8")
    return {"raw": value, "url": quote(value, safe=""), "url with '/' kept": quote(value),
            "form": quote_plus(value, safe=""), "json": json.dumps(value)[1:-1], "base64": base64.b64encode(raw).decode(),
            "base64url": base64.urlsafe_b64encode(raw).decode(),
            "base64 unpadded": base64.b64encode(raw).decode().rstrip("=")}


def credential_leaks(outputs: dict[str, str]) -> list[str]:
    return sorted({f"{output}: {label} ({form})"
                   for output, text in outputs.items()
                   for label, value in CREDENTIALS.items()
                   for form, encoded in encoded_forms(value).items() if encoded in text})


def sha256_hex(data: bytes | str) -> str:
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def echoes_a_credential(body: bytes) -> bool:
    text = body.decode("utf-8", "replace")
    return any(encoded in text for value in CREDENTIALS.values() for encoded in encoded_forms(value).values())


def credential_digest_leaks(outputs: dict[str, str], sent_bodies: list[bytes]) -> list[str]:
    """Digests a reader could test guesses against: of a credential itself, or of a body that echoed one."""
    digests = {f"credential {label} ({form})": sha256_hex(encoded)
               for label, value in CREDENTIALS.items() for form, encoded in encoded_forms(value).items()}
    digests.update({f"response body #{index} echoing a credential": sha256_hex(body)
                    for index, body in enumerate(sent_bodies) if echoes_a_credential(body)})
    return sorted({f"{output}: {label}" for output, text in outputs.items()
                   for label, digest in digests.items() if digest in text})


SPEC = {
    "openapi": "3.0.3", "info": {"title": "credential echo", "version": "1"},
    "components": {"securitySchemes": {
        "Bearer": {"type": "http", "scheme": "bearer"}, "Basic": {"type": "http", "scheme": "basic"},
        "Key": {"type": "apiKey", "in": "header", "name": "X-Api-Key"},
        "Session": {"type": "apiKey", "in": "cookie", "name": "session"}}},
    "security": [{"Bearer": [], "Key": [], "Session": []}, {"Basic": [], "Key": [], "Session": []}],
    "paths": {
        "/users/{id}": {"get": {"operationId": "getUser", "responses": {"200": {"description": "OK"}}, "parameters": [
            {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}},
            {"name": "api_token", "in": "query", "required": True, "schema": {"type": "string"}},
            {"name": "tenant", "in": "query", "required": True, "schema": {"type": "string"}}]}},
        "/admin/export": {"get": {"operationId": "getAdminExport", "responses": {"200": {"description": "OK"}}}},
    },
}


def identity(name: str, ticket: str, **extra):
    entry = {"token": TOKENS[name], "headers": {"X-Api-Key": KEYS[name], "Cookie": f"session={COOKIES[name]}",
                                                "X-Session-Ticket": ticket}}
    entry.update(extra)
    return entry


CONFIG = {
    "identities": {
        "owner": identity("owner", TICKETS["owner"], id="7001", parameters={"id": "7001"},
                          auth_header_names=["X-Session-Ticket"]),
        # The visitor's ticket comes from an environment reference, resolved when the configuration loads.
        "visitor": identity("visitor", "${" + ENV_TICKET + "}", id="7002", parameters={"id": "7002"},
                            auth_header_names=["X-Session-Ticket"]),
        "anonymous": {},
        "roles": {"admin": identity("admin", TICKETS["admin"], role="administrator")},
    },
    "bola": {
        "GET /users/{id}": {"resource_id_paths": ["id"], "private_data_paths": ["tax_id"]},
        "GET /admin/export": {"required_role": "administrator", "owner_role": "administrator", "visitor_role": "user"},
    },
    "parameter_values": {"GET /users/{id}": {"common": {"api_token": QUERY_TOKEN, "tenant": "tenant-acme-eu-01"}}},
}


class EchoingAPI:
    """A loopback API that echoes the caller's credentials in many shapes (worst case for redaction)."""

    def __init__(self):
        outer = self
        self.sent: list[bytes] = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802 (http.server API)
                status, body, content_type = outer.answer(self.path, self.headers)
                raw = body if isinstance(body, bytes) else json.dumps(body).encode()
                outer.sent.append(raw)
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.target = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    @staticmethod
    def answer(raw_path, headers):
        parts = urlsplit(raw_path)
        auth, key, cookie = headers.get("Authorization"), headers.get("X-Api-Key"), headers.get("Cookie")
        caller = next((name for name in TOKENS if auth == TOKENS[name] and key == KEYS[name]), None)
        if caller is None:
            return 401, {"error": "Unauthorized"}, "application/json"
        bare = scheme_less(auth)
        echo = {
            "line": f"Authorization: {auth}; X-Api-Key: {key}; Cookie: {cookie}; "
                    f"X-Session-Ticket: {headers.get('X-Session-Ticket')}",
            "nested": {"level1": [{"level2": {"value": bare}}, {"cookie": cookie.partition("=")[2]}]},
            "url": quote(bare, safe=""), "url_path": quote(bare), "form": quote_plus(key, safe=""),
            "b64": base64.b64encode(bare.encode()).decode(), "b64url": base64.urlsafe_b64encode(key.encode()).decode(),
            "query": "api_token=" + ",".join(parse_qs(parts.query).get("api_token", [])),
            "authorization_header": auth,
        }
        if auth.startswith("Basic "):
            echo["decoded_basic"] = base64.b64decode(bare).decode()
            echo["pw_echo"] = echo["decoded_basic"].partition(":")[2]
        if key.isdigit():
            echo["numeric_key"] = int(key)
        if parts.path in ("/users/7001", "/users/7002"):
            uid = parts.path.rsplit("/", 1)[1]
            # Object-level flaw on purpose: the Visitor reads the Owner's record.
            return 200, {"id": uid, "tax_id": f"TAXPRIVATE-{uid}-business", "note": f"business-note-{uid}-keep",
                         "contact": "alice.owner@example.test", "debug": echo}, "application/json"
        if parts.path == "/admin/export":
            text = (f"caller={auth}\nkey={key}\ncookie={cookie}\n"
                    f"b64={base64.b64encode(bare.encode()).decode()}\nrow business-export-row-keep\n")
            if caller in ("owner", "admin"):
                return 200, text.encode(), "text/plain"
            return 403, ("forbidden for " + text).encode(), "text/plain"
        return 404, {"error": "Not found"}, "application/json"


class CliCredentialBoundaryTests(unittest.TestCase):
    """Real CLI scans against the echoing API, default and opt-in."""

    @classmethod
    def setUpClass(cls):
        cls.runs = {}
        temporary = tempfile.TemporaryDirectory(prefix="granttrace-issue-125-")
        cls.addClassCleanup(temporary.cleanup)
        cls.folder = Path(temporary.name)
        (cls.folder / "spec.json").write_text(json.dumps(SPEC), encoding="utf-8")
        (cls.folder / "config.json").write_text(json.dumps(CONFIG), encoding="utf-8")
        for mode, extra in (("default", []), ("opt-in", ["--include-sensitive-evidence"])):
            out = cls.folder / mode
            out.mkdir()
            outputs, codes, sent = {}, [], []
            for scan in ("first", "second"):
                api = EchoingAPI()
                try:
                    code, console = cls.call(["--spec", str(cls.folder / "spec.json"),
                                              "--config", str(cls.folder / "config.json"),
                                              "--target", api.target, "--delay", "0",
                                              "--output", str(out / f"{scan}.html"),
                                              "--export-json", str(out / f"{scan}.json"),
                                              "--export-sarif", str(out / f"{scan}.sarif"), *extra])
                finally:
                    api.close()
                    sent.extend(api.sent)
                codes.append(code)
                outputs[f"{scan} console"] = console
            summary, gh_output = out / "summary.md", out / "github-output.txt"
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(gh_output)}):
                diff_code, diff_console = cls.call(["diff", str(out / "first.json"), str(out / "second.json"),
                                                    "--export-json", str(out / "comparison.json"), "--github-actions"])
            outputs["diff console"] = diff_console
            for path in sorted(out.iterdir()):
                outputs[path.name] = path.read_text(encoding="utf-8")
            cls.runs[mode] = SimpleNamespace(codes=codes, diff_code=diff_code, outputs=outputs, sent=sent,
                                             report=json.loads((out / "first.json").read_text(encoding="utf-8")))

    @classmethod
    def call(cls, arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, {ENV_TICKET: TICKETS["visitor"]}), redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(arguments)
        return code, stdout.getvalue() + stderr.getvalue()

    def test_scans_complete_and_exercise_every_output(self):
        for mode, run in self.runs.items():
            with self.subTest(mode=mode):
                self.assertEqual(run.codes, [0, 0], run.outputs["first console"])
                self.assertEqual(run.diff_code, 0, run.outputs["diff console"])
                for name in ("first.html", "first.json", "first.sarif", "comparison.json", "summary.md"):
                    self.assertIn(name, run.outputs)
                # The object-level flaw was found, so evidence bodies with every echo are in the reports.
                self.assertIn(("BOLA", "GET /users/{id}", "CONFIRMED"),
                              {(r["check"], r["endpoint"], r["verdict"]) for r in run.report["results"]})

    def test_default_reports_disclose_no_configured_credential_in_any_encoding(self):
        self.assertEqual(credential_leaks(self.runs["default"].outputs), [])

    def test_opt_in_reports_disclose_no_configured_credential_in_any_encoding(self):
        self.assertEqual(credential_leaks(self.runs["opt-in"].outputs), [])

    def test_default_reports_carry_no_digest_of_an_echoed_credential(self):
        run = self.runs["default"]
        self.assertTrue(any(echoes_a_credential(body) for body in run.sent))
        self.assertEqual(credential_digest_leaks(run.outputs, run.sent), [])

    def test_opt_in_reports_carry_no_digest_of_an_echoed_credential(self):
        run = self.runs["opt-in"]
        self.assertEqual(credential_digest_leaks(run.outputs, run.sent), [])

    def test_digests_of_responses_without_credentials_are_kept(self):
        # Negative control: a body that echoes no credential keeps the digest of the bytes received.
        unauthorized = json.dumps({"error": "Unauthorized"}).encode()
        self.assertIn(unauthorized, self.runs["default"].sent)
        self.assertIn(sha256_hex(unauthorized), self.runs["default"].outputs["first.json"])

    def test_opt_in_still_keeps_business_evidence(self):
        reports = self.runs["opt-in"].outputs["first.json"] + self.runs["opt-in"].outputs["first.html"]
        for value in BUSINESS:
            with self.subTest(value=value):
                self.assertIn(value, reports)

    def test_opt_in_keeps_the_query_and_response_around_a_redacted_credential(self):
        report = self.runs["opt-in"].report
        bola = next(r for r in report["results"] if r["check"] == "BOLA" and r["endpoint"] == "GET /users/{id}")
        url = bola["evidence"]["target_url"]
        self.assertIn("tenant=tenant-acme-eu-01", url)
        self.assertIn("api_token=" + quote(REDACTED, safe=""), url)
        body = json.loads(bola["evidence"]["owner"]["body"])
        self.assertEqual(body["tax_id"], "TAXPRIVATE-7001-business")
        self.assertEqual(body["debug"]["numeric_key"], REDACTED)
        self.assertEqual(body["debug"]["nested"]["level1"][0]["level2"]["value"], REDACTED)

    def test_default_and_opt_in_reach_the_same_verdicts(self):
        verdicts = {mode: sorted((r["check"], r["endpoint"], r["verdict"]) for r in run.report["results"])
                    for mode, run in self.runs.items()}
        self.assertEqual(verdicts["default"], verdicts["opt-in"])


class EvidenceBoundaryTests(unittest.TestCase):
    """The sanitizer contract behind the reports."""

    def test_base64_echoes_of_a_credential_are_redacted_by_default(self):
        bare = "SYNTHETIC-b64+token/value="
        raw = bare.encode()
        body = {"b64": base64.b64encode(raw).decode(), "b64url": base64.urlsafe_b64encode(raw).decode(),
                "unpadded": base64.b64encode(raw).decode().rstrip("="), "count": 3}
        safe = json.loads(sanitize_body(json.dumps(body), secret_values=["Bearer " + bare]))
        self.assertEqual(safe, {"b64": REDACTED, "b64url": REDACTED, "unpadded": REDACTED, "count": 3})

    def test_decoded_basic_credentials_are_redacted_by_default(self):
        # Neutral keys: the value itself must be recognised, not a sensitive-looking key name.
        safe = sanitize_evidence({"pair": f"{BASIC_USER}:{BASIC_PASSWORD}", "pw_echo": BASIC_PASSWORD,
                                  "user": BASIC_USER}, secret_values=[VISITOR_TOKEN])
        self.assertEqual(safe, {"pair": REDACTED, "pw_echo": REDACTED, "user": BASIC_USER})

    def test_derived_forms_need_eight_characters(self):
        # A short configured value is still redacted as configured; its base64 form and a short
        # Basic password are not matched, so ordinary text that happens to equal them survives.
        short_basic = "Basic " + base64.b64encode(b"svc:pw12").decode()
        safe = sanitize_evidence({"configured": "abcdef", "b64_of_short": "YWJjZGVm", "short_value": "pw12"},
                                 secret_values=["abcdef", short_basic])
        self.assertEqual(safe, {"configured": REDACTED, "b64_of_short": "YWJjZGVm", "short_value": "pw12"})

    def test_opt_in_redacts_credentials_and_keeps_everything_else(self):
        credential = "SYNTHETIC-opt-in+credential/42="
        number = "123456789012345"
        body = {"echo": credential, "url": quote(credential, safe=""), "form": quote_plus(credential, safe=""),
                "b64": base64.b64encode(credential.encode()).decode(), "nested": [{"deep": {"v": credential}}],
                "number": int(number), "email": "alice@example.test", "token": "business-token-label",
                "secret_note": "business value under a sensitive-looking key", "count": 3}
        safe = json.loads(sanitize_body(json.dumps(body), include_sensitive=True,
                                        secret_values=["alice@example.test"], credential_values=[credential, number]))
        self.assertEqual(safe, {**body, "echo": REDACTED, "url": REDACTED, "form": REDACTED, "b64": REDACTED,
                                "nested": [{"deep": {"v": REDACTED}}], "number": REDACTED})

    def test_opt_in_redacts_credentials_in_text_bodies_and_json_strings(self):
        credential = "SYNTHETIC-text+credential/43="
        text = f"caller={credential}\nrow business-row-keep\n"
        self.assertEqual(sanitize_body(text, include_sensitive=True, credential_values=[credential]),
                         f"caller={REDACTED}\nrow business-row-keep\n")
        self.assertEqual(sanitize_body(json.dumps("Bearer " + credential), include_sensitive=True,
                                       credential_values=["Bearer " + credential]), json.dumps(REDACTED))
        self.assertEqual(sanitize_text(f"see https://api.test/x?k={quote(credential, safe='')}&page=2",
                                       include_sensitive=True, credential_values=[credential]),
                         f"see https://api.test/x?k={quote(REDACTED, safe='')}&page=2")

    def test_opt_in_url_keeps_ordinary_query_values_and_redacts_credentials(self):
        credential = "SYNTHETIC-url+credential/44="
        url = f"https://api.test/v1/{quote(credential, safe='')}/items?api_token={quote_plus(credential)}&page=2&q=a+b"
        safe = sanitize_url(url, include_sensitive=True, credential_values=[credential])
        self.assertEqual(safe, f"https://api.test/v1/{REDACTED}/items?api_token={quote(REDACTED, safe='')}&page=2&q=a+b")
        self.assertEqual(sanitize_url("https://api.test/v1/items?page=2&q=a+b", include_sensitive=True,
                                      credential_values=[credential]), "https://api.test/v1/items?page=2&q=a+b")

    def test_omitted_body_digests_are_taken_after_redacting_credentials(self):
        credential = "SYNTHETIC-digest+credential/45="
        text = "caller=" + credential + "\nrow business-row-keep\n"
        redacted_text = "caller=" + REDACTED + "\nrow business-row-keep\n"
        self.assertEqual(sanitize_body(text, secret_values=[credential]),
                         "[UNPARSEABLE BODY OMITTED; sha256=" + sha256_hex(redacted_text) + "]")
        self.assertEqual(sanitize_body(json.dumps("Bearer " + credential), secret_values=["Bearer " + credential]),
                         "[UNSTRUCTURED JSON STRING OMITTED; sha256=" + sha256_hex(json.dumps(REDACTED)) + "]")
        broken = '{"broken": "' + credential
        self.assertEqual(sanitize_text(broken, secret_values=[credential]),
                         "[UNPARSEABLE JSON TEXT OMITTED; sha256=" + sha256_hex('{"broken": "' + REDACTED) + "]")
        # A body that is only an HTTP Basic password must not become a digest of that password.
        self.assertEqual(sanitize_body(BASIC_PASSWORD, secret_values=[VISITOR_TOKEN]),
                         "[UNPARSEABLE BODY OMITTED; sha256=" + sha256_hex(REDACTED) + "]")

    def test_omitted_body_digests_without_credentials_are_unchanged(self):
        self.assertEqual(sanitize_body("plain row business-row-keep", secret_values=["SYNTHETIC-unrelated-value"]),
                         f"[UNPARSEABLE BODY OMITTED; sha256={sha256_hex('plain row business-row-keep')}]")
        self.assertEqual(body_sha256("plain row"), sha256_hex("plain row"))

    def test_opt_in_without_credentials_keeps_its_earlier_contract(self):
        body = {"echo": "known-business-secret-value", "count": 3}
        self.assertEqual(json.loads(sanitize_body(json.dumps(body), include_sensitive=True,
                                                  secret_values=["known-business-secret-value"])), body)


class CredentialFormCoverageTests(unittest.TestCase):
    """Echo shapes beyond the common ones: other Authorization schemes, lower-case hex, JSON escapes."""

    CUSTOM = "ApiKey SYNTHETIC-custom-scheme-7d41c9e2"
    ENCODED = "SYNTHETIC+lower/hex=1234"

    def test_a_token_of_another_scheme_is_redacted_without_its_scheme_word(self):
        for token in (self.CUSTOM, "DPoP SYNTHETIC-dpop-proof-5b2e8a10", "apikey SYNTHETIC-lower-scheme-1a2b"):
            value = token.split(" ", 1)[1]
            for include_sensitive in (False, True):
                with self.subTest(token=token.split()[0], include_sensitive=include_sensitive):
                    safe = json.loads(sanitize_body(json.dumps({"echo": value, "full": token, "count": 3}),
                                                    include_sensitive=include_sensitive, credential_values=[token]))
                    self.assertEqual(safe, {"echo": REDACTED, "full": REDACTED, "count": 3})
                    url = sanitize_url(f"https://api.test/x?k={quote(value, safe='')}&page=2",
                                       include_sensitive=include_sensitive, credential_values=[token])
                    self.assertNotIn(quote(value, safe=""), url)
                    self.assertIn("page=", url)
            self.assertEqual(redact_credentials({"echo": value, "row": "business-row-keep"}, [token]),
                             {"echo": REDACTED, "row": "business-row-keep"})
        text = f"caller={self.CUSTOM.split(' ', 1)[1]}\nrow business-row-keep\n"
        self.assertEqual(sanitize_body(text, include_sensitive=True, credential_values=[self.CUSTOM]),
                         f"caller={REDACTED}\nrow business-row-keep\n")
        self.assertEqual(evidence_body_sha256(text, credential_values=[self.CUSTOM]),
                         sha256_hex(f"caller={REDACTED}\nrow business-row-keep\n"))

    def test_only_credentials_lose_a_scheme_word_and_only_from_eight_characters(self):
        # The scheme word alone and ordinary text are kept.
        body = json.dumps({"doc": "Send the ApiKey header", "count": 3})
        self.assertEqual(json.loads(sanitize_body(body, include_sensitive=True, credential_values=[self.CUSTOM])),
                         {"doc": "Send the ApiKey header", "count": 3})
        # A short value after another scheme is matched only with its scheme word.
        short = json.loads(sanitize_body(json.dumps({"full": "ApiKey sk-1234", "bare": "sk-1234"}),
                                         include_sensitive=True, credential_values=["ApiKey sk-1234"]))
        self.assertEqual(short, {"full": REDACTED, "bare": "sk-1234"})
        # A configured business value is never split at a space.
        safe = json.loads(sanitize_body(json.dumps({"region_label": "Northwest-Europe-01"}),
                                        secret_values=["Region Northwest-Europe-01"]))
        self.assertEqual(safe, {"region_label": "Northwest-Europe-01"})

    def test_lower_case_percent_encoded_echoes_are_redacted(self):
        lower = quote(self.ENCODED, safe="").lower().replace("synthetic", "SYNTHETIC")
        self.assertNotEqual(lower, quote(self.ENCODED, safe=""))
        lower_plus = quote_plus(self.ENCODED, safe="").lower().replace("synthetic", "SYNTHETIC")
        for include_sensitive in (False, True):
            with self.subTest(include_sensitive=include_sensitive):
                safe = json.loads(sanitize_body(json.dumps({"echo": lower, "form": lower_plus, "count": 3}),
                                                include_sensitive=include_sensitive,
                                                credential_values=[self.ENCODED]))
                self.assertEqual(safe, {"echo": REDACTED, "form": REDACTED, "count": 3})
        text = f"echo={lower}\nrow business-row-keep\n"
        self.assertEqual(sanitize_body(text, include_sensitive=True, credential_values=[self.ENCODED]),
                         f"echo={REDACTED}\nrow business-row-keep\n")
        self.assertEqual(sanitize_body(text, credential_values=[self.ENCODED]),
                         "[UNPARSEABLE BODY OMITTED; sha256="
                         + sha256_hex(f"echo={REDACTED}\nrow business-row-keep\n") + "]")

    # What URL encoders write for one password. They differ in the characters that they leave as they are.
    PASSWORD = "it's (50%) *sale*! a~b/c+d&e"
    PERCENT_ENCODED = {
        "Python quote": "it%27s%20%2850%25%29%20%2Asale%2A%21%20a~b/c%2Bd%26e",
        "Python quote_plus, Go QueryEscape, Ruby CGI.escape": "it%27s+%2850%25%29+%2Asale%2A%21+a~b%2Fc%2Bd%26e",
        "PHP rawurlencode, Ruby url_encode": "it%27s%20%2850%25%29%20%2Asale%2A%21%20a~b%2Fc%2Bd%26e",
        "PHP urlencode": "it%27s+%2850%25%29+%2Asale%2A%21+a%7Eb%2Fc%2Bd%26e",
        "JavaScript encodeURIComponent": "it's%20(50%25)%20*sale*!%20a~b%2Fc%2Bd%26e",
        "JavaScript encodeURI": "it's%20(50%25)%20*sale*!%20a~b/c+d&e",
        "URLSearchParams, HTML form, Java URLEncoder": "it%27s+%2850%25%29+*sale*%21+a%7Eb%2Fc%2Bd%26e",
        "Go PathEscape": "it%27s%20%2850%25%29%20%2Asale%2A%21%20a~b%2Fc+d&e",
        ".NET WebUtility.UrlEncode": "it%27s+(50%25)+*sale*!+a%7Eb%2Fc%2Bd%26e",
        ".NET HttpUtility.UrlEncode": "it%27s+(50%25)+*sale*!+a%7eb%2fc%2bd%26e",
        "hex digits in mixed case": "it%27s%20%2850%25%29%20%2asale%2A%21%20a%7eb%2Fc%2bd%26e",
        "encodeURIComponent twice": "it's%2520(50%2525)%2520*sale*!%2520a~b%252Fc%252Bd%2526e",
        "HTML form, then encodeURIComponent": "it%2527s%2B%252850%2525%2529%2B*sale*%2521%2Ba%257Eb%252Fc%252Bd%2526e",
    }

    def test_percent_encoded_echoes_are_redacted_whichever_characters_are_escaped(self):
        credential = "Basic " + base64.b64encode(f"visitor:{self.PASSWORD}".encode()).decode()
        for encoder, echo in self.PERCENT_ENCODED.items():
            record = {"note": f"100% of {echo} from client", "count": 3}
            expected = {"note": f"100% of {REDACTED} from client", "count": 3}
            text = f"100% of {echo}\nrow business-row-keep\n"
            for include_sensitive in (False, True):
                with self.subTest(encoder=encoder, include_sensitive=include_sensitive):
                    self.assertEqual(json.loads(sanitize_body(json.dumps(record), include_sensitive=include_sensitive,
                                                              credential_values=[credential])), expected)
                    self.assertEqual(evidence_body_sha256(text, include_sensitive, credential_values=[credential]),
                                     sha256_hex(f"100% of {REDACTED}\nrow business-row-keep\n"))
            with self.subTest(encoder=encoder, layer="report writer"):
                self.assertEqual(redact_credentials(record, [credential]), expected)

    def test_a_cookie_configured_percent_encoded_is_redacted_where_it_is_echoed_decoded(self):
        # Express signs a session as "s:<id>.<signature>" and sends it percent-encoded; req.cookies has it decoded.
        cookie = "connect.sid=s%3ASYNTHETIC-session.SYNTHETIC%2Bsignature%2F9; theme=dark"
        for echo in ("s%3ASYNTHETIC-session.SYNTHETIC%2Bsignature%2F9", "s:SYNTHETIC-session.SYNTHETIC+signature/9",
                     "s%3aSYNTHETIC-session.SYNTHETIC%2bsignature/9",
                     base64.b64encode(b"s:SYNTHETIC-session.SYNTHETIC+signature/9").decode()):
            record = {"note": f"unknown session {echo}", "theme_name": "dark-blue"}
            expected = {"note": f"unknown session {REDACTED}", "theme_name": "dark-blue"}
            for include_sensitive in (False, True):
                with self.subTest(echo=echo, include_sensitive=include_sensitive):
                    safe = json.loads(sanitize_body(json.dumps(record), include_sensitive=include_sensitive,
                                                    credential_values=[cookie]))
                    self.assertEqual(safe["note"], expected["note"])
            with self.subTest(echo=echo, layer="report writer"):
                self.assertEqual(redact_credentials(record, [cookie]), expected)

    def test_base64_padding_and_cookie_settings_are_not_redacted_all_over_the_evidence(self):
        padded = base64.b64encode(b"visitor:SYNTHETIC-pw-1").decode()
        self.assertTrue(padded.endswith("=="))
        session = "SYNTHETIC-session-5b1d9e"
        body = json.dumps({"id": 7101, "state": "open", "count": 1, "formula": "a = b"})
        url = "https://h.test/orders/7101?page=1"
        browser = f"lang=en; v=1; cookie_consent=1; cookieconsent_status=open; session={session}; has_session=1"
        for credential in ("Basic " + padded, "Bearer " + padded, padded, browser):
            for include_sensitive in (False, True):
                with self.subTest(credential=credential, include_sensitive=include_sensitive):
                    options = {"include_sensitive": include_sensitive, "secret_values": [credential],
                               "credential_values": [credential]}
                    self.assertEqual(json.loads(sanitize_body(body, **options)), json.loads(body))
                    self.assertEqual(sanitize_text("total = 1, see /orders/7101", **options),
                                     "total = 1, see /orders/7101")
                    self.assertEqual(sanitize_url(url, **options), url if include_sensitive
                                     else url.replace("page=1", "page=%5BREDACTED%5D"))
                    for echo in (padded, session):
                        if echo in credential:
                            self.assertEqual(sanitize_text(f"got {echo}!", **options), f"got {REDACTED}!")

    def test_a_short_cookie_is_redacted_when_its_name_identifies_a_credential(self):
        for include_sensitive in (False, True):
            with self.subTest(include_sensitive=include_sensitive):
                self.assertEqual(sanitize_text("sid ab12 is open", include_sensitive=include_sensitive,
                                               credential_values=["lang=en; sid=ab12"]), f"sid {REDACTED} is open")

    def test_short_values_do_not_rename_the_fields_of_a_record(self):
        # Test accounts are often called "owner" and "visitor", with a password to match.
        token = "SYNTHETIC-token-5b1d9e"
        record = {"status": "ok", "evidence": {
            "owner": {"status": 200, "body": '{"name": "owner", "status": "us"}', token: 1},
            "visitor": {"status": 403, "body": '{"visitor": {"name": "Bob"}}'}}}
        for include_sensitive in (False, True):
            with self.subTest(include_sensitive=include_sensitive):
                safe = sanitize_record(record, include_sensitive=include_sensitive,
                                       credential_values=["owner", "visitor", "us", token])
                self.assertEqual(list(safe), ["status", "evidence"])
                evidence = safe["evidence"]
                self.assertEqual(list(evidence), ["owner", "visitor"])
                self.assertEqual((evidence["owner"]["status"], evidence["visitor"]["status"]), (200, 403))
                self.assertEqual(list(evidence["owner"]), ["status", "body", REDACTED])
                # The keys of a response are data like its values.
                self.assertNotRegex(evidence["owner"]["body"], "owner|us")
                self.assertEqual(list(json.loads(evidence["visitor"]["body"])), [REDACTED])

    def test_digest_of_a_url_echo_is_taken_with_the_url_decoded(self):
        # A URL inside a text body can encode a credential in a way no listed form spells.
        partly = quote(self.ENCODED)  # '/' left as is
        text = f"redirect https://cb.test/r?api_token={partly}&page=2\n"
        for include_sensitive in (False, True):
            with self.subTest(include_sensitive=include_sensitive):
                digest = evidence_body_sha256(text, include_sensitive, credential_values=[self.ENCODED])
                self.assertEqual(digest, sha256_hex(f"redirect https://cb.test/r?api_token={quote(REDACTED, safe='')}"
                                                    "&page=2\n"))

    def test_digest_of_a_json_body_that_escapes_a_credential_is_credential_free(self):
        escaped = self.ENCODED.replace("/", "\\u002f").replace("+", "\\u002b")
        bodies = ('{"echo": "' + escaped + '", "note": "business-note-keep"}',
                  '{"echo": "' + self.ENCODED.replace("/", "\\/") + '", "note": "business-note-keep"}')
        expected = sha256_hex(json.dumps({"echo": REDACTED, "note": "business-note-keep"}, ensure_ascii=False,
                                         sort_keys=True))
        for body in bodies:
            for include_sensitive in (False, True):
                with self.subTest(body=body, include_sensitive=include_sensitive):
                    self.assertEqual(evidence_body_sha256(body, include_sensitive, credential_values=[self.ENCODED]),
                                     expected)
                    self.assertNotIn(self.ENCODED, sanitize_body(body, include_sensitive=include_sensitive,
                                                                 credential_values=[self.ENCODED]))
        # A JSON string body made only of the escaped credential.
        self.assertEqual(sanitize_body('"' + escaped + '"', credential_values=[self.ENCODED]),
                         "[UNSTRUCTURED JSON STRING OMITTED; sha256=" + sha256_hex(json.dumps(REDACTED)) + "]")

    def test_digests_without_credentials_stay_the_digest_of_the_bytes(self):
        for body in ('{"note": "\\u0041\\u002f business-note-keep"}', "plain row business-row-keep\n",
                     "see https://cb.test/r?page=2&q=a%2fb\n"):
            for include_sensitive in (False, True):
                with self.subTest(body=body, include_sensitive=include_sensitive):
                    self.assertEqual(evidence_body_sha256(body, include_sensitive,
                                                          credential_values=[self.ENCODED, self.CUSTOM]),
                                     sha256_hex(body))


def offline_auditor(include_sensitive_evidence: bool, visitor_token: str = ADMIN_TOKEN) -> APISentinelAuditor:
    spec = Path(__file__).resolve().parents[1] / "examples" / "mock-server" / "openapi.json"
    return APISentinelAuditor(
        spec_path=str(spec), target_base_url="http://127.0.0.1:8080", request_delay=0,
        include_sensitive_evidence=include_sensitive_evidence,
        identities_config={"owner": {"id": "1001", "token": OWNER_TOKEN, "parameters": {"user_id": "1001"}},
                           "visitor": {"id": "1002", "token": visitor_token, "parameters": {"user_id": "1002"}},
                           "anonymous": {"id": None, "parameters": {}}})


class ConfiguredCredentialTests(unittest.TestCase):
    """Which values of a configuration a scan treats as its credentials."""

    def test_a_browser_cookie_header_adds_its_sessions_and_not_its_settings(self):
        header = ("lang=en; theme=dark; cookie_consent=1; sidebar=open; gate=ab; token=xyz789; "
                  "PHPSESSID=SYNTHETICsession; quoted=\"SYNTHETIC-quoted\"")
        spec = {"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {},
                "components": {"securitySchemes": {"gate": {"type": "apiKey", "in": "cookie", "name": "gate"}}}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "spec.json"
            path.write_text(json.dumps(spec), encoding="utf-8")
            auditor = APISentinelAuditor(str(path), "http://127.0.0.1:8080", identities_config={
                "owner": {"id": "1", "headers": {"Cookie": header}, "parameters": {"lang": "en", "theme": "dark"}},
                "visitor": {"id": "2", "token": "Bearer SYNTHETIC-visitor"}, "anonymous": {}})
        # "gate" is declared by the specification, so its value counts however short it is.
        self.assertEqual(auditor.config_secret_values(), {
            header, "ab", "xyz789", "SYNTHETICsession", "SYNTHETIC-quoted",
            "Bearer SYNTHETIC-visitor", "SYNTHETIC-visitor"})


class EvidenceDigestTests(unittest.TestCase):
    """The response digest recorded with every observation never depends on a configured credential."""

    def test_observation_digest_is_taken_after_redacting_configured_credentials(self):
        raw = json.dumps({"echo": scheme_less(OWNER_TOKEN), "count": 3})
        for include_sensitive in (False, True):
            with self.subTest(include_sensitive=include_sensitive):
                record = offline_auditor(include_sensitive)._safe_body(HTTPResult(200, raw))
                self.assertEqual(record["sha256"], sha256_hex(json.dumps({"echo": REDACTED, "count": 3})))
                self.assertNotEqual(record["sha256"], sha256_hex(raw))

    def test_observation_of_a_token_of_another_scheme_keeps_neither_value_nor_digest(self):
        token = "DPoP SYNTHETIC-dpop-proof-5b2e8a10"
        raw = json.dumps({"echo": token.split(" ", 1)[1], "count": 3})
        for include_sensitive in (False, True):
            with self.subTest(include_sensitive=include_sensitive):
                record = offline_auditor(include_sensitive, visitor_token=token)._safe_body(HTTPResult(200, raw))
                self.assertNotIn(token.split(" ", 1)[1], json.dumps(record))
                self.assertEqual(record["sha256"], sha256_hex(json.dumps({"echo": REDACTED, "count": 3})))

    def test_observation_digest_without_credentials_is_the_digest_of_the_body(self):
        raw = json.dumps({"note": "business-note-keep", "count": 3})
        self.assertEqual(offline_auditor(False)._safe_body(HTTPResult(200, raw))["sha256"], sha256_hex(raw))


class ReportWriterGuardTests(unittest.TestCase):
    """The report writer removes configured credentials even from a record that kept one."""

    def test_report_writer_redacts_a_configured_credential_left_in_a_record(self):
        spec = Path(__file__).resolve().parents[1] / "examples" / "mock-server" / "openapi.json"
        auditor = offline_auditor(True)
        auditor._record_result({"method": "GET", "path": "/items/{id}"}, "BOLA", Verdict.SUSPICIOUS,
                               "Offline guard regression",
                               {"owner": auditor._safe_body(HTTPResult(200, json.dumps({"count": 3})))})
        # A future evidence path that forgot the credential boundary would leave a record like this.
        auditor.results[0]["evidence"]["late_note"] = "echo " + scheme_less(OWNER_TOKEN) + " business-kept"
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            args = SimpleNamespace(output=str(folder / "r.html"), export_json=str(folder / "r.json"),
                                   export_sarif=None, report_lang="en", insecure=False,
                                   target="http://127.0.0.1:8080")
            with redirect_stdout(io.StringIO()):
                cli._export_reports(args, auditor, str(spec), 0.0)
            outputs = {name: (folder / name).read_text(encoding="utf-8") for name in ("r.html", "r.json")}
        for name, text in outputs.items():
            with self.subTest(output=name):
                self.assertNotIn(scheme_less(OWNER_TOKEN), text)
                self.assertNotIn(json.dumps(scheme_less(OWNER_TOKEN))[1:-1], text)
                self.assertIn("business-kept", text)


if __name__ == "__main__":
    unittest.main()
