"""A declared read-only POST keeps every rule main had; route ownership of a POST is never guessed.

NEW-01: the POST identifier rules refuse every form of the POST vocabulary (base, third person or
plural, -ing) in an operationId and in a path piece, as main 98581c9 did. The only intended
relaxation is a plural that names a collection, as a whole path piece (POST /refunds/search); it is
listed in _POST_COLLECTION_PLURALS and does not apply to an operationId.

NEW-02: a POST goes to a documented operation declared read-only only when the path as sent and
the path once decoded both route to declared, safe operations and to nothing else. An encoded
slash or backslash in a POST path makes route ownership uncertain and is refused by the auditor
and by the transport base policy. Every dynamic test uses a 127.0.0.1 server started here.
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import granttrace.scan_safety as scan_safety  # noqa: E402
from granttrace.auditor import APISentinelAuditor  # noqa: E402
from granttrace.scan_safety import concrete_path_risk, concrete_request_risk, read_only_risk  # noqa: E402
from granttrace.transport import HttpTransport  # noqa: E402

ORIGIN = "http://127.0.0.1:9"


def _main_forms(verb: str) -> List[str]:
    """The identifier forms main 98581c9 refused for a POST vocabulary word (its _word_forms)."""
    forms = [verb, verb + ("es" if verb.endswith(("s", "x", "z", "ch", "sh", "o")) else "s"),
             (verb[:-1] if verb.endswith("e") else verb) + "ing"]
    if verb in {"reset", "submit", "stop", "transfer", "drop", "ban", "unban"}:
        forms.append(verb + verb[-1] + "ing")
    return forms


# The 22 third-person or plural forms the review found weakened (vocab_report.md section 3).
REVIEW_WEAKENED = ("accepts", "bans", "clears", "confirms", "declines", "destroys", "drops", "kills", "logouts",
                   "purges", "redeems", "refunds", "renews", "resends", "rotates", "signouts", "unarchives",
                   "unbans", "unblocks", "unlinks", "unlocks", "unsubscribes")


def post(path: str = "/items/search", operation_id: str = "searchItems", summary: str = "") -> Dict[str, Any]:
    return {"method": "POST", "path": path, "operation_id": operation_id, "summary": summary}


class PostIdentifierParityWithMainTests(unittest.TestCase):
    def test_collection_plurals_are_a_short_explicit_list(self) -> None:
        plurals = scan_safety._POST_COLLECTION_PLURALS
        self.assertLessEqual(len(plurals), 12)
        for word in ("accepts", "confirms", "destroys", "logouts", "purges", "redeems", "renews", "resends",
                     "rotates", "signouts", "unarchives", "unbans", "unblocks", "unlinks", "unsubscribes",
                     "clears"):
            self.assertNotIn(word, plurals)

    def test_every_main_form_in_an_operation_id_is_refused(self) -> None:
        for verb in scan_safety._POST_ACTIONS:
            for form in _main_forms(verb):
                for operation_id in (form + "AndSearch", form + "_and_search", form.upper() + "_SEARCH"):
                    with self.subTest(operation_id=operation_id):
                        self.assertIsNotNone(read_only_risk(post(operation_id=operation_id)))

    def test_every_main_form_as_a_path_piece_is_refused_unless_it_is_a_listed_collection(self) -> None:
        for verb in scan_safety._POST_ACTIONS:
            for form in _main_forms(verb):
                collection = form in scan_safety._POST_COLLECTION_PLURALS
                # As written, in other cases, and with the first letter percent-encoded.
                spellings = (form, form.upper(), form.capitalize(), "%" + format(ord(form[0]), "02X") + form[1:])
                for spelling in spellings:
                    for path in (f"/{spelling}/search", f"/search/{spelling}", f"/items/{spelling};x=1/search"):
                        with self.subTest(path=path):
                            if collection and spelling == form:
                                self.assertIsNone(concrete_path_risk("POST", path))
                            else:
                                if collection:
                                    continue  # case variants of a listed collection follow the router rule
                                self.assertIsNotNone(concrete_path_risk("POST", path))
                                self.assertIsNotNone(concrete_request_risk("POST", ORIGIN + path))
                    with self.subTest(template=spelling):
                        if not collection and spelling == form:
                            self.assertIsNotNone(read_only_risk(post(path=f"/{form}/search")))
                    with self.subTest(piece_in_words=spelling):
                        # Inside a longer piece the form leads a phrase, not a collection name.
                        self.assertIsNotNone(concrete_path_risk("POST", f"/{form}-search"))

    def test_the_review_corpus_is_refused_in_all_five_positions(self) -> None:
        for form in REVIEW_WEAKENED:
            with self.subTest(form=form):
                self.assertIsNotNone(read_only_risk(post(operation_id=form + "AndSearch")))
                if form in scan_safety._POST_COLLECTION_PLURALS:
                    self.assertIsNone(concrete_path_risk("POST", f"/{form}/search"))
                    self.assertIsNone(read_only_risk(post(path=f"/{form}/search", operation_id="searchItems")))
                    continue
                self.assertIsNotNone(concrete_path_risk("POST", f"/items/{form}"))
                self.assertIsNotNone(concrete_path_risk("POST", f"/{form}/search"))
                self.assertIsNotNone(read_only_risk(post(path=f"/{form}/search")))
                self.assertIsNotNone(read_only_risk(post(path=f"/search/{form}")))

    def test_the_intended_relaxation_still_reads_collections(self) -> None:
        for path, operation_id in (("/refunds/search", "searchRefunds"), ("/bans/search", "searchBans"),
                                   ("/retries/search", "searchRetries"), ("/unlocks/query", "queryUnlocks"),
                                   ("/declines/search", "searchDeclines"), ("/kills/search", "searchKills"),
                                   ("/runs/query", "queryRuns"), ("/reruns/search", "searchReruns")):
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(post(path=path, operation_id=operation_id)))
                self.assertIsNone(concrete_request_risk("POST", ORIGIN + path))

    def test_get_never_refuses_what_post_reads(self) -> None:
        # POST is never weaker than GET: every piece GET refuses, POST refuses as well.
        for verb in tuple(scan_safety._POST_ACTIONS) + tuple(scan_safety._SIDE_EFFECT_ACTIONS):
            for form in _main_forms(verb):
                with self.subTest(form=form):
                    if concrete_path_risk("GET", f"/items/{form}") is not None:
                        self.assertIsNotNone(concrete_path_risk("POST", f"/items/{form}"))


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
                payload = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_HEAD = _answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


OK = {"200": {"description": "ok"}}
SPEC = {"openapi": "3.0.3", "info": {"title": "post routing", "version": "1"},
        "paths": {"/api/reports/search": {"post": {"operationId": "searchReports", "responses": OK}},
                  "/api/{collection}": {"post": {"operationId": "createInCollection", "responses": OK,
                                                 "parameters": [{"name": "collection", "in": "path",
                                                                 "required": True, "schema": {"type": "string"}}]}},
                  "/api/files/{name}/search": {"post": {"operationId": "searchFile", "responses": OK,
                                                        "parameters": [{"name": "name", "in": "path",
                                                                        "required": True,
                                                                        "schema": {"type": "string"}}]}}}}
IDENTITIES = {"owner": {"id": "1001", "token": "Bearer OWNER_TOK"},
              "visitor": {"id": "1002", "token": "Bearer VISITOR_TOK"}, "anonymous": {}}


class PostRouteOwnershipTests(unittest.TestCase):
    def setUp(self) -> None:
        self.recorder = _Recorder()
        self.addCleanup(self.recorder.close)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        spec_path = Path(folder.name) / "openapi.json"
        spec_path.write_text(json.dumps(SPEC), encoding="utf-8")
        self.auditor = APISentinelAuditor(
            str(spec_path), self.recorder.origin, request_delay=0, identities_config=IDENTITIES,
            bola_config={"POST /api/reports/search": {"read_only": True, "body": {"q": "x"}},
                         "POST /api/files/{name}/search": {"read_only": True, "body": {"q": "x"}}})

    def send(self, path: str):
        before = len(self.recorder.seen)
        result = self.auditor._http_request("POST", self.recorder.origin + path, data={"q": "x"},
                                            identity_name="owner")
        return result, len(self.recorder.seen) - before

    def test_the_declared_operation_is_sent(self) -> None:
        result, reached = self.send("/api/reports/search")
        self.assertIsNone(result.refusal)
        self.assertEqual(reached, 1)

    def test_an_encoded_separator_that_routes_elsewhere_is_refused(self) -> None:
        for path in ("/api/reports%2Fsearch", "/api/reports%2fsearch", "/api/reports%5Csearch",
                     "/api/reports%252Fsearch"):
            with self.subTest(path=path):
                result, reached = self.send(path)
                self.assertEqual((result.status, reached), (0, 0))
                self.assertIsNotNone(result.refusal)

    def test_a_path_that_routes_to_no_declared_operation_as_sent_is_refused(self) -> None:
        # Decoded, this is the declared operation; as sent, no documented POST route owns it.
        result, reached = self.send("/api/reports/%73earch")
        self.assertEqual((result.status, reached), (0, 0))

    def test_an_encoded_slash_inside_a_declared_parameter_is_refused(self) -> None:
        # Raw, /api/files/a%2Fb/search routes to the declared template; decoded it has another shape.
        result, reached = self.send("/api/files/a%2Fb/search")
        self.assertEqual((result.status, reached), (0, 0))

    def test_the_transport_refuses_an_encoded_separator_in_a_post_path(self) -> None:
        transport = HttpTransport(request_delay=0, request_timeout=2, max_response_bytes=4096, insecure_ssl=False)
        for path in ("/api/reports%2Fsearch", "/api/reports%5csearch"):
            with self.subTest(path=path):
                attempts: List[int] = []
                result = transport.send("POST", self.recorder.origin + path, {}, {"q": "x"},
                                        on_attempt=lambda: attempts.append(1))
                self.assertEqual((result.status, attempts), (0, []))
                self.assertEqual(result.refusal["safety_signal"], "path_ambiguity")
        # A GET keeps the documented behaviour: an interior encoded slash is data.
        result = transport.send("GET", self.recorder.origin + "/api/projects/group%2Fproject", {})
        self.assertIsNone(result.refusal)
        self.assertEqual([item["method"] for item in self.recorder.seen], ["GET"])


if __name__ == "__main__":
    unittest.main()
