"""One side-effect vocabulary for GET, HEAD and read-only POST (IND-03, IND-04).

IND-03  The GET and HEAD action vocabulary was much narrower than the POST one. A specification
        that documented ``GET /payments/{id}/refund``, ``GET /cache/purge`` or ``GET /email/verify``
        was scanned with the identities' real credentials, and a template filled with such a
        value (``/reports/{kind}`` sent as ``/reports/refund``) was sent too.
IND-04  A word run together in a single case (``deleteall``, ``DELETEALL``, ``createreport``,
        ``getorcreate``) was not split into words, although a case-insensitive router may route
        it to ``DeleteAll``; its camelCase spelling was refused.
INF-01  Third-person forms of verbs ending in a consonant and "y" were generated as "modifys", so
        "Modifies the record" was not recognised.
FP-01   A declared read-only POST on a collection whose plural is also a verb form
        (``POST /refunds/search``, ``POST /bans/search``) was refused.

Contract pinned here:

* GET and HEAD refuse the side-effect words in their base (imperative) form wherever an action
  word is read: path segments and filled values, operationIds, and affirmative prose. Their
  plurals and -ing forms (``/refunds``, ``/runs``, ``/jobs/running``) are collections and
  states and are still read, as are noun compounds with a metadata word (``refund-status``).
* What a GET or HEAD refuses, a declared read-only POST refuses as well; no POST rule is weaker
  than before.
* A single-case word that starts with an action verb of five or more letters and continues with
  anything other than an inflection of that verb gets the decision of its camelCase spelling.

Every dynamic check talks only to a loopback server on 127.0.0.1 started by the test.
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
from urllib.parse import quote, unquote

from granttrace import cli as api_sentinel
from granttrace import scan_safety
from granttrace.auditor import APISentinelAuditor
from granttrace.scan_safety import (
    concrete_path_risk,
    concrete_request_risk,
    query_write_risk,
    read_only_body_risk,
    read_only_risk,
)

CONCLUSIVE_NEGATIVE = {"SECURE", "PUBLIC", "AUTHORIZED"}
ORIGIN = "http://127.0.0.1:9"

# The side-effect words IND-03 named, plus the ones the same review listed as administrative or
# lifecycle actions. Each is refused in its base form as a GET/HEAD action word.
SIDE_EFFECT_VERBS = (
    "refund", "redeem", "renew", "purge", "clear", "drop", "destroy", "logout", "signout", "unsubscribe",
    "confirm", "verify", "resend", "retry", "kill", "ban", "unlock", "rotate", "truncate", "accept",
    "decline", "impersonate", "run", "rerun", "reboot", "restart", "shutdown", "abort", "flush", "wipe",
    "unban", "unblock", "unarchive", "unlink", "unregister", "deregister", "logoff", "signoff",
)
SIDE_EFFECT_PATHS = (
    "/payments/{id}/refund", "/cache/purge", "/cache/clear", "/tables/{id}/drop", "/sessions/{id}/destroy",
    "/auth/logout", "/auth/signout", "/newsletter/unsubscribe", "/orders/{id}/confirm", "/email/verify",
    "/codes/resend", "/jobs/{id}/retry", "/processes/{id}/kill", "/users/{id}/ban", "/users/{id}/unlock",
    "/keys/{id}/rotate", "/vouchers/{id}/redeem", "/subscriptions/{id}/renew", "/tables/{id}/truncate",
    "/invites/{id}/accept", "/invites/{id}/decline", "/users/{id}/impersonate", "/jobs/{id}/run",
    "/devices/{id}/reboot", "/cache/flush", "/devices/{id}/wipe", "/jobs/{id}/abort", "/services/{id}/restart",
    "/hosts/{id}/shutdown", "/users/{id}/unblock", "/auth/log-out", "/auth/sign_out", "/auth/logOff",
    "/hosts/{id}/shut-down", "/jobs/{id}/RUN", "/cache/Purge",
)
SIDE_EFFECT_OPERATION_IDS = (
    "refundPayment", "purgeCache", "logOutUser", "log_out_user", "signOut", "sign-out-session", "getItemAndRefund",
    "clear_cache", "rotate-key", "unsubscribeUser", "verifyEmail", "runJob", "shutDownHost", "dropTable",
)
SIDE_EFFECT_SUMMARIES = (
    "Refund a payment", "Refunds the specified charge", "Purges the cache", "Purge cached objects",
    "Rotates its signing key", "Log out the current user", "Logs out the active session",
    "Sign out current account", "Unsubscribe the user from the list", "Clear session state",
    "Run the nightly export", "Verify an email address", "Confirm a pending order", "Drop the table",
    "Kill worker process", "Impersonate target account", "Truncates the audit table", "Permanently purges all caches",
    "Get or refund a payment",
)
SIDE_EFFECT_DESCRIPTIONS = (
    "This endpoint refunds the payment.", "Returns the token and rotates its secret.",
    "This GET operation runs the migration job.", "The request will purge every cached object.",
    "Returns the user, then logs out the session.",
)
# Third-person forms of consonant-y verbs (INF-01).
CONSONANT_Y_PROSE = ("Modifies the record", "This endpoint modifies the record", "Verifies the token",
                     "Retries the failed job", "Then modifies the record")

READ_PATHS = (
    "/refunds", "/refunds/{id}", "/payments/{id}/refunds", "/runs", "/runs/{id}", "/workflows/{id}/runs",
    "/jobs/running", "/bans", "/guilds/{id}/bans", "/players/{id}/unlocks", "/retries", "/declines", "/kills",
    "/reboots", "/purges", "/confirmations/{id}", "/verifications/{id}", "/clearances/{id}", "/rotations/{id}",
    "/redemptions/{id}", "/renewals/{id}", "/subscriptions/{id}", "/invitations/{id}", "/drops", "/logs",
    "/refund-status/{id}", "/run_details/{id}", "/ban-reasons", "/retry-policy", "/jobs/{id}/run-status",
    "/items/deleted", "/creators", "/scheduled", "/publishers", "/cancellations", "/accepted", "/startup",
    "/me/mailFolders/deletedItems", "/payloads", "/payroll", "/runtime", "/bandwidth", "/refundable-orders",
)
READ_OPERATION_IDS = ("listRefunds", "getRun", "listRunningJobs", "getRefundStatus", "refundStatus", "runDetails",
                      "listWorkflowRuns", "getGuildBans", "banReasons")
READ_SUMMARIES = (
    "Refund details", "Run status", "Runs", "Bans", "Running jobs", "Refunds for a payment", "Runs of a workflow",
    "Get key rotation record", "Clearance status", "Retry policy", "Refund", "Audit logs",
    "Returns payment details and does not refund or cancel the charge",
    "To accept or decline an invite, use POST. This GET returns existing invite details.",
)
# Plural and -ing forms of the existing GET/HEAD vocabulary have been refused since v2.7 (documented:
# "transfers", "imports", "updates"); this change keeps them refused.
STRICT_GET_PATHS = ("/uploads", "/transfers", "/updates", "/imports", "/deleting", "/deletes", "/transferring")

RUN_TOGETHER = ("deleteall", "DELETEALL", "Deleteall", "DeLeTeAlL", "createreport", "CREATEREPORT", "resetpassword",
                "cancelorder", "getorcreate", "GETORCREATE", "findorinsert", "getandset", "fetchorgenerate",
                "purgeall", "clearcache", "refundpayment", "unlockall", "withdrawfunds", "updaterole",
                "deletedata", "ＤＥＬＥＴＥＡＬＬ")
# Whole-word inflections and derivations of an action verb are single words, not a verb and an object.
DERIVED_WORDS = ("deleted", "created", "creators", "scheduled", "scheduler", "publishers",
                 "cancellations", "confirmations", "confirmed", "rotations", "updater", "enablement",
                 "refundable", "assignments", "startup", "startups", "submittals", "verified", "renewal")
# Pairs of a single-case spelling and the camelCase spelling it must agree with.
CAMEL_PAIRS = (("deleteall", "deleteAll"), ("createreport", "createReport"), ("refundpayment", "refundPayment"),
               ("refundstatus", "refundStatus"), ("purgeall", "purgeAll"), ("rundetails", "runDetails"))


def endpoint(method: str = "GET", path: str = "/items/{id}", **metadata: str) -> Dict[str, Any]:
    return {"method": method, "path": path, **metadata}


def concrete(path: str) -> str:
    return path.replace("{id}", "1001")


class GetHeadSideEffectVocabularyTests(unittest.TestCase):
    """IND-03: GET and HEAD recognise the side effects the POST rules already knew."""

    def test_side_effect_paths_are_refused_as_templates_and_as_concrete_requests(self) -> None:
        for method in ("GET", "HEAD", "get"):
            for path in SIDE_EFFECT_PATHS:
                with self.subTest(method=method, path=path):
                    risk = read_only_risk(endpoint(method, path))
                    self.assertIsNotNone(risk)
                    assert risk is not None
                    self.assertEqual(risk["safety_signal"], "path")
                    self.assertTrue(risk["safety_reason"].endswith("no request was sent"))
                    self.assertIsNotNone(concrete_path_risk(method, concrete(path)))
                    self.assertIsNotNone(concrete_request_risk(method, ORIGIN + concrete(path)))

    def test_every_verb_in_every_identifier_spelling(self) -> None:
        for verb in SIDE_EFFECT_VERBS:
            for path in (f"/items/{{id}}/{verb}", f"/items/{verb}-item", f"/items/{verb}_item",
                         f"/items/{verb}Item", f"/items/{verb.upper()}", f"/items/{verb.capitalize()}"):
                with self.subTest(verb=verb, path=path):
                    self.assertIsNotNone(read_only_risk(endpoint("GET", path)))
                    self.assertIsNotNone(concrete_path_risk("HEAD", concrete(path)))
            for operation_id in (f"{verb}Item", f"{verb}_item", f"{verb}-item", f"getItemAnd{verb.capitalize()}"):
                with self.subTest(verb=verb, operation_id=operation_id):
                    risk = read_only_risk(endpoint("GET", operation_id=operation_id))
                    self.assertIsNotNone(risk)
                    assert risk is not None
                    self.assertEqual(risk["safety_signal"], "operation_id")

    def test_identifiers_and_prose_name_the_side_effect(self) -> None:
        for operation_id in SIDE_EFFECT_OPERATION_IDS:
            with self.subTest(operation_id=operation_id):
                risk = read_only_risk(endpoint("GET", operation_id=operation_id))
                self.assertIsNotNone(risk)
                assert risk is not None
                self.assertEqual(risk["safety_signal"], "operation_id")
        for field, texts in (("summary", SIDE_EFFECT_SUMMARIES), ("description", SIDE_EFFECT_DESCRIPTIONS)):
            for text in texts:
                with self.subTest(field=field, text=text):
                    for method in ("GET", "HEAD"):
                        risk = read_only_risk(endpoint(method, **{field: text}))
                        self.assertIsNotNone(risk, (method, text))
                        assert risk is not None
                        self.assertEqual(risk["safety_signal"], field)

    def test_consonant_y_verbs_in_the_third_person(self) -> None:
        for text in CONSONANT_Y_PROSE:
            with self.subTest(text=text):
                self.assertIsNotNone(read_only_risk(endpoint("GET", summary=text)))
                self.assertIsNotNone(read_only_risk(endpoint("POST", "/records/search", summary=text)))

    def test_a_filled_value_gets_the_literal_decision(self) -> None:
        for verb in SIDE_EFFECT_VERBS + RUN_TOGETHER:
            for template in ("/reports/{}", "/reports/{}.json", "/a/{}/b", "/reports/x;{}"):
                path = template.replace("{}", quote(verb, safe=""))
                with self.subTest(value=verb, path=path):
                    literal = read_only_risk(endpoint("GET", unquote(path)))
                    if literal is not None:
                        self.assertIsNotNone(concrete_path_risk("GET", path))
                        self.assertIsNotNone(concrete_path_risk("HEAD", path))
                    self.assertIsNotNone(concrete_path_risk("GET", "/reports/" + quote(verb, safe="")))


class ReadEndpointsStayReadTests(unittest.TestCase):
    """The new vocabulary does not refuse ordinary read endpoints."""

    def test_collections_states_and_noun_compounds_are_read(self) -> None:
        for method in ("GET", "HEAD"):
            for path in READ_PATHS:
                with self.subTest(method=method, path=path):
                    self.assertIsNone(read_only_risk(endpoint(method, path)))
                    self.assertIsNone(concrete_path_risk(method, concrete(path)))
                    self.assertIsNone(concrete_request_risk(method, ORIGIN + concrete(path)))

    def test_read_identifiers_and_prose_are_read(self) -> None:
        for operation_id in READ_OPERATION_IDS:
            with self.subTest(operation_id=operation_id):
                self.assertIsNone(read_only_risk(endpoint("GET", "/items/{id}", operation_id=operation_id)))
        for text in READ_SUMMARIES:
            with self.subTest(summary=text):
                self.assertIsNone(read_only_risk(endpoint("GET", summary=text)))
                self.assertIsNone(read_only_risk(endpoint("GET", description=text)))

    def test_existing_strict_plurals_are_unchanged(self) -> None:
        for path in STRICT_GET_PATHS:
            with self.subTest(path=path):
                self.assertIsNotNone(read_only_risk(endpoint("GET", path)))
                self.assertIsNotNone(concrete_path_risk("GET", path))


class PostIsNeverWeakerThanGetTests(unittest.TestCase):
    """GET/HEAD and read-only POST decide the same words the same way; POST may only be stricter."""

    def test_post_refuses_what_get_refuses(self) -> None:
        corpus = [concrete(path) for path in SIDE_EFFECT_PATHS] + ["/reports/" + quote(value, safe="")
                                                                   for value in RUN_TOGETHER]
        corpus += [f"/items/{verb}" for verb in SIDE_EFFECT_VERBS]
        for path in corpus:
            with self.subTest(path=path):
                self.assertIsNotNone(concrete_path_risk("GET", path))
                self.assertIsNotNone(concrete_path_risk("POST", path))
                self.assertIsNotNone(concrete_request_risk("POST", ORIGIN + path))
                # A specification path is literal text: the template check reads it decoded.
                self.assertIsNotNone(read_only_risk(endpoint("POST", unquote(path) + "/search",
                                                             operation_id="searchItems")))
        for text in SIDE_EFFECT_SUMMARIES + CONSONANT_Y_PROSE:
            with self.subTest(summary=text):
                self.assertIsNotNone(read_only_risk(endpoint("POST", "/records/search", summary=text)))
        for operation_id in SIDE_EFFECT_OPERATION_IDS:
            with self.subTest(operation_id=operation_id):
                self.assertIsNotNone(read_only_risk(endpoint("POST", "/records/search", operation_id=operation_id)))
        # A body or query action names the side effect in its base form, as a GET path segment does.
        for verb in SIDE_EFFECT_VERBS:
            with self.subTest(action=verb):
                self.assertIsNotNone(read_only_body_risk({"action": verb}))
                self.assertIsNotNone(query_write_risk(ORIGIN + "/x?action=" + verb))

    def test_read_only_post_on_a_plural_collection_is_allowed(self) -> None:
        for path, operation_id in (("/refunds/search", "searchRefunds"), ("/bans/search", "searchBans"),
                                   ("/retries/search", "searchRetries"), ("/unlocks/query", "queryUnlocks"),
                                   ("/runs/query", "queryRuns"), ("/subscriptions/search", "searchSubscriptions"),
                                   ("/invitations/lookup", "lookupInvitations"), ("/reports/search", "searchReports")):
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(endpoint("POST", path, operation_id=operation_id)))
                self.assertIsNone(concrete_path_risk("POST", path))
                self.assertIsNone(concrete_request_risk("POST", ORIGIN + path))

    def test_no_post_rule_is_weakened(self) -> None:
        # Refused before this change and still refused: -ing identifiers and every prose form of the POST vocabulary.
        for path, operation_id in (("/clearing/search", "searchClearing"), ("/refunding/search", "searchRefunding"),
                                   ("/x/search", "clearingSearch"), ("/refunds/refund", "searchRefunds")):
            with self.subTest(path=path, operation_id=operation_id):
                self.assertIsNotNone(read_only_risk(endpoint("POST", path, operation_id=operation_id)))
        for path in ("/clearing/search", "/refunding/search", "/refunds/refund", "/bans/ban"):
            with self.subTest(concrete=path):
                self.assertIsNotNone(concrete_path_risk("POST", path))
        for text in ("Clear history", "Clears all entries", "Refunds the payment", "Purges cached entries",
                     "Bans the member"):
            with self.subTest(summary=text):
                self.assertIsNotNone(read_only_risk(endpoint("POST", "/x/search", operation_id="searchX",
                                                             summary=text)))
        for body in ({"action": "refund"}, {"action": "clearing"}, {"op": "purges"}, {"mode": "ban"}):
            with self.subTest(body=body):
                self.assertIsNotNone(read_only_body_risk(body))
                self.assertIsNotNone(query_write_risk(ORIGIN + "/x?" + "&".join(f"{k}={v}" for k, v in body.items())))


class RunTogetherWordTests(unittest.TestCase):
    """IND-04: a single-case word gets the decision of its camelCase spelling."""

    def test_single_case_action_words_are_refused_everywhere_an_action_is_read(self) -> None:
        for value in RUN_TOGETHER:
            encoded = quote(value, safe="")
            with self.subTest(value=value):
                for method in ("GET", "HEAD", "POST"):
                    self.assertIsNotNone(concrete_path_risk(method, "/reports/" + encoded), method)
                    self.assertIsNotNone(concrete_request_risk(method, ORIGIN + "/reports/" + encoded), method)
                self.assertIsNotNone(read_only_risk(endpoint("GET", "/reports/" + value)))
                self.assertIsNotNone(read_only_risk(endpoint("GET", operation_id=value)))
                self.assertIsNotNone(read_only_risk(endpoint("POST", "/reports/search", operation_id=value)))
                self.assertIsNotNone(query_write_risk(ORIGIN + "/reports?action=" + encoded))
                self.assertIsNotNone(read_only_body_risk({"action": value}))
                self.assertIsNotNone(read_only_body_risk({"command": "cart." + value}))

    def test_inflections_and_derivations_are_single_words(self) -> None:
        for value in DERIVED_WORDS:
            with self.subTest(value=value):
                self.assertIsNone(concrete_path_risk("GET", "/reports/" + value))
                self.assertIsNone(concrete_path_risk("GET", "/reports/" + value.upper()))
                self.assertIsNone(read_only_risk(endpoint("GET", "/reports/" + value)))

    def test_single_case_and_camel_case_agree(self) -> None:
        for single, camel in CAMEL_PAIRS:
            for spelling in (single, single.upper()):
                with self.subTest(single=spelling, camel=camel):
                    expected = concrete_path_risk("GET", "/reports/" + camel) is None
                    self.assertEqual(concrete_path_risk("GET", "/reports/" + spelling) is None, expected)
                    self.assertEqual(read_only_risk(endpoint("GET", operation_id=spelling)) is None,
                                     read_only_risk(endpoint("GET", operation_id=camel)) is None)

    def test_the_writers_own_word_starts_decide_mixed_case(self) -> None:
        # A lower-to-upper case change marks a word start. A verb is split out of a word written in
        # one case, or where such a change falls at the verb's end; otherwise camelCase decides.
        # settle (an invoice, a trade) is a vocabulary word, so findAndSettle is a compound write.
        for value in ("DeLeTeAlL", "DELETEall", "deleteALL", "ReFundPayment", "findAndSettle"):
            with self.subTest(refused=value):
                self.assertIsNotNone(concrete_path_risk("GET", "/reports/" + value))
        for value in ("ReSettlement", "deletedItems", "createdAt", "UpdatedBy", "CancellationPolicy",
                      "RefundStatus", "runDetails", "Purges"):
            with self.subTest(read=value):
                self.assertIsNone(concrete_path_risk("GET", "/reports/" + value))
                self.assertIsNone(read_only_risk(endpoint("GET", operation_id=value)))

    def test_a_folding_that_changes_letters_is_read_in_one_case(self) -> None:
        # The dotless i and the long s fold to ASCII letters; the writer's case changes cannot be
        # mapped onto the folded word, so it is read as written in one case (the stricter reading).
        for value in ("w\u0131thdrawall", "\u017fubmitorder", "W\u0130THDRAWALL"):
            with self.subTest(value=value):
                self.assertIsNotNone(concrete_path_risk("GET", "/reports/" + quote(value, safe="")))

    def test_a_read_and_a_write_word_run_together_only_when_the_write_is_whole(self) -> None:
        for value in ("getandsettings", "findorderstatus", "listandsettings"):
            with self.subTest(read=value):
                self.assertIsNone(concrete_path_risk("GET", "/reports/" + value))
        for value in ("getandset", "getandsetall", "findorinsertrow"):
            with self.subTest(compound=value):
                self.assertIsNotNone(concrete_path_risk("GET", "/reports/" + value))

    def test_the_router_and_word_readings_still_agree_on_lower_case_ascii(self) -> None:
        # concrete_path_risk skips the router reading for lower-case ASCII pieces; both readings must agree.
        for piece in RUN_TOGETHER + DERIVED_WORDS + tuple(SIDE_EFFECT_VERBS):
            if piece.isascii() and piece == piece.lower():
                with self.subTest(piece=piece):
                    self.assertEqual(scan_safety._routed_words(piece), scan_safety._words(piece))


# ---------------------------------------------------------------------------
# End to end: the CLI and the Python API against a loopback server
# ---------------------------------------------------------------------------

class _Recorder:
    def __init__(self) -> None:
        self.requests: List[Tuple[str, str]] = []
        self.lock = threading.Lock()
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                with recorder.lock:
                    recorder.requests.append((self.command, self.path))
                auth = self.headers.get("Authorization") or ""
                if not auth:
                    status, document = 401, {"error": "Unauthorized"}
                elif "VISITOR" in auth and "1001" in self.path:
                    status, document = 403, {"error": "Forbidden"}
                else:
                    status, document = 200, {"id": "1001", "secret": "s-1001"}
                data = json.dumps(document).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_HEAD = do_POST = do_GET

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def paths(self) -> List[str]:
        with self.lock:
            return [path for _, path in self.requests]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


ID_PARAMETER = {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
SCAN_SIDE_EFFECTS = {
    "/payments/{id}/refund": "refundPayment", "/invites/{id}/accept": "acceptInvite", "/auth/log-out": "logOutUser",
    "/admin/users/{id}/impersonate": "impersonateUser", "/jobs/{id}/run": "runJob", "/keys/{id}/rotate": "rotateKey",
    "/cache/purge": "purgeCache", "/email/verify": "verifyEmail", "/tables/{id}/drop": "dropTable",
    "/reports/deleteall": "deleteall", "/carts/current": "getorcreate",
}
SCAN_READS = {"/payments/{id}": "getPayment", "/refunds/{id}": "getRefund", "/runs/{id}": "getRun",
              "/subscriptions/{id}": "getSubscription", "/invitations/{id}": "getInvitation"}


class EndToEndScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.recorder = _Recorder()
        self.addCleanup(self.recorder.close)
        temporary = tempfile.TemporaryDirectory(prefix="granttrace-ind03-")
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        paths: Dict[str, Any] = {}
        for path, operation_id in {**SCAN_SIDE_EFFECTS, **SCAN_READS}.items():
            operation: Dict[str, Any] = {"operationId": operation_id, "responses": {"200": {"description": "ok"}}}
            if "{id}" in path:
                operation["parameters"] = [ID_PARAMETER]
            paths[path] = {"get": operation}
        self.spec = {"openapi": "3.0.3", "info": {"title": "IND-03 scan", "version": "1"},
                     "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
                     "security": [{"bearer": []}], "paths": paths}
        self.identities = {"owner": {"id": "1001", "token": "Bearer OWNER_TOK", "parameters": {"id": "1001"}},
                           "visitor": {"id": "1002", "token": "Bearer VISITOR_TOK", "parameters": {"id": "1002"}},
                           "anonymous": {}}
        self.config = {"identities": self.identities,
                       "bola": {f"GET {path}": {"resource_id_paths": ["id"]} for path in SCAN_READS}}
        self.spec_path = self.folder / "openapi.json"
        self.config_path = self.folder / "config.json"
        self.spec_path.write_text(json.dumps(self.spec), encoding="utf-8")
        self.config_path.write_text(json.dumps(self.config), encoding="utf-8")

    def cli(self, *arguments: str) -> Tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = api_sentinel.main(["--spec", str(self.spec_path), "--config", str(self.config_path),
                                      *arguments])
        return code, err.getvalue()

    def test_dry_run_plan_and_scan_refuse_side_effects_before_any_request(self) -> None:
        plan_path = self.folder / "plan.json"
        code, err = self.cli("--dry-run", "--export-json", str(plan_path))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.recorder.paths(), [])
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        blocked = {item["endpoint"] for item in plan["operations"] if item.get("safety_blocked")}
        self.assertEqual(blocked, {f"GET {path}" for path in SCAN_SIDE_EFFECTS})

        report_path = self.folder / "report.json"
        code, err = self.cli("--target", self.recorder.origin, "--delay", "0", "--export-json", str(report_path))
        self.assertEqual(code, 0, err)
        received = self.recorder.paths()
        for path in SCAN_SIDE_EFFECTS:
            for identity_id in ("1001", "1002"):
                self.assertNotIn(path.replace("{id}", identity_id), received)
        for path in SCAN_READS:
            self.assertIn(path.replace("{id}", "1001"), received)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        records = [record for record in report["results"]
                   if record["endpoint"] in {f"GET {path}" for path in SCAN_SIDE_EFFECTS}]
        self.assertTrue(records)
        for record in records:
            with self.subTest(endpoint=record["endpoint"], check=record["check"]):
                self.assertEqual(record["verdict"], "SKIPPED")
                self.assertNotIn(record["verdict"], CONCLUSIVE_NEGATIVE)
                self.assertEqual(record["evidence"]["reason_category"], "safety_policy")
                self.assertEqual(record["evidence"]["requests_attempted"], 0)
                self.assertIn("no request was sent", record["reason"])

    def test_safe_templates_filled_with_side_effect_values_are_not_sent(self) -> None:
        kind = {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}
        for value in ("refund", "purge", "verify", "deleteall", "DELETEALL", "getorcreate"):
            with self.subTest(value=value):
                spec = json.loads(json.dumps(self.spec))
                spec["paths"] = {"/reports/{kind}": {"get": {
                    "operationId": "getReportView", "summary": "Read one report view", "parameters": [kind],
                    "responses": {"200": {"description": "ok"}}}}}
                spec_path = self.folder / f"spec-{len(self.recorder.paths())}-{abs(hash(value))}.json"
                spec_path.write_text(json.dumps(spec), encoding="utf-8")
                auditor = APISentinelAuditor(
                    str(spec_path), self.recorder.origin, request_delay=0, max_workers=1,
                    identities_config=self.identities,
                    parameter_values={"GET /reports/{kind}": {"owner": {"kind": value}, "visitor": {"kind": value}}})
                endpoint_ = next(item for item in auditor.parser.get_endpoints())
                before = len(self.recorder.paths())
                with contextlib.redirect_stdout(io.StringIO()):
                    auditor.audit_endpoint_bola(endpoint_)
                self.assertEqual(len(self.recorder.paths()), before)
                self.assertEqual(auditor.stats["transport_attempts"], 0)
                self.assertTrue(auditor.results)
                for record in auditor.results:
                    self.assertNotIn(record["verdict"], CONCLUSIVE_NEGATIVE)
                    self.assertEqual(record["verdict"], "SKIPPED")
                    self.assertEqual(record["evidence"]["reason_category"], "safety_policy")

    def test_the_transport_base_policy_refuses_the_new_words_on_its_own(self) -> None:
        from granttrace.transport import HttpTransport

        transport = HttpTransport(request_delay=0, request_timeout=3, max_response_bytes=4096, insecure_ssl=False,
                                  base_url=self.recorder.origin)
        for path in ("/payments/1001/refund", "/cache/purge", "/email/verify", "/reports/deleteall",
                     "/reports/DELETEALL", "/carts/getorcreate"):
            for method in ("GET", "HEAD"):
                with self.subTest(method=method, path=path):
                    attempts: List[int] = []
                    result = transport.send(method, self.recorder.origin + path, {},
                                            on_attempt=lambda: attempts.append(1))
                    self.assertEqual((result.status, attempts), (0, []))
                    refusal: Optional[Dict[str, str]] = result.refusal
                    self.assertIsNotNone(refusal)
                    assert refusal is not None
                    self.assertEqual(refusal["policy_layer"], "transport_base")
                    self.assertEqual(refusal["safety_signal"], "path")
        for path in ("/refunds/1001", "/runs/1001", "/jobs/running"):
            with self.subTest(read=path):
                self.assertEqual(transport.send("GET", self.recorder.origin + path, {}).status, 401)
        self.assertEqual(sorted(self.recorder.paths()), sorted(["/refunds/1001", "/runs/1001", "/jobs/running"]))


if __name__ == "__main__":
    unittest.main()
