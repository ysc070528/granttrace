"""Action words that are also common read nouns (R-1), and singular resource names before an id (R-6).

close, resume, resolve, complete, reverse, end, leave, test, fire, scale, star and post name a write
when they are the action on a resource: the last piece of a path (/accounts/{id}/close), the piece
before its last (/tickets/close/{id}), followed by an object they act on (closeTicket,
chat.postMessage, "Resolve an incident"). They are reads as nouns: a plural collection, a noun
compound (closePrice, testResults, end-date, leave-requests), or a read action on them ("Check if
a gist is starred"). Where the path alone cannot tell, the documented operation decides: its
operationId or summary must lead with a read action and name the word (Kubernetes
readAppsV1NamespacedDeploymentScale, GitHub "Check if a gist is starred", getCandidateResume), or
name the word with an object it reads (resolveHostname). Without that, the operation is refused.

A concrete path is decided the same way: the word in an action position is refused unless the
path routes to a documented template that has that word as a literal in the same place and whose
metadata cleared it. Values filled into a template are never cleared. A transport built without
the specification refuses every such path.

R-6: a singular noun-homograph resource name followed by an identifier (/refund/{id}, /run/{id}) is
read when the operationId or summary leads with a read action and names it (getRefund); otherwise
it stays refused. A synthesized operationId (get_/refund/{id}) is never read evidence.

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
from granttrace.auditor import APISentinelAuditor
from granttrace.scan_safety import concrete_path_risk, concrete_request_risk, read_only_risk
from granttrace.transport import HttpTransport

OK = {"200": {"description": "ok"}}
IDENTITIES = {"owner": {"id": "1001", "token": "Bearer OWNER_TOK", "parameters": {"id": "1001"}},
              "visitor": {"id": "1002", "token": "Bearer VISITOR_TOK", "parameters": {"id": "1002"}},
              "anonymous": {}}


def ep(path: str = "/api/items/{id}", operation_id: str = "", summary: str = "", description: str = "",
       method: str = "GET") -> Dict[str, Any]:
    return {"method": method, "path": path, "operation_id": operation_id, "summary": summary,
            "description": description}


def fill(path: str) -> str:
    return path.replace("{id}", "1001").replace("{name}", "web").replace("{namespace}", "default").replace(
        "{gist_id}", "g1").replace("{symbol}", "AAPL").replace("{owner}", "o").replace("{repo}", "r")


# The 25 false negatives of the round-two corpus, as the corpus states them.
ROUND_TWO_PATHS = ("/subscriptions/{id}/resume", "/accounts/{id}/close", "/webhooks/{id}/test",
                   "/tasks/{id}/complete", "/tickets/{id}/close", "/incidents/{id}/resolve", "/api/hooks/fire",
                   "/api/apps/{id}/scale", "/api/chat.postMessage", "/api/repos/{id}/star")
ROUND_TWO_OPERATION_IDS = ("resolveIncident", "closeTicket", "starRepo")
ROUND_TWO_SUMMARIES = ("Resolve an incident", "Close the ticket")

MORE_PATHS = ("/sessions/{id}/end", "/groups/{id}/leave", "/transactions/{id}/reverse", "/orders/{id}/complete",
              "/deployments/{name}/scale", "/tickets/close/{id}", "/api/alerts/{id}/resolve",
              "/api/v1/accounts/{id}/close/", "/api/accounts/{id}/close.json", "/api/tickets/{id}/close-ticket",
              "/api/admin/close-all-accounts", "/api/chat/post-message", "/api/subscriptions/{id}/RESUME")
MORE_OPERATION_IDS = ("completeTask", "resumeSubscription", "endCall", "leaveGroup", "reverseTransaction",
                      "testWebhook", "fireEvent", "scaleDeployment", "chat.postMessage", "Tickets_Close",
                      "closeUserAccount", "closeaccount", "resolveincident", "postmessage")
MORE_SUMMARIES = ("Resume a subscription", "Complete the task", "Leave a group", "Reverse a transaction",
                  "Closes the account", "Permanently closes the account", "Fire an event", "Test the webhook",
                  "Star a repository", "Post a message to a channel", "Scale a deployment", "End the call",
                  "Resolves all open incidents")

# Reads that must stay reads (negative controls).
READ_ENDPOINTS = (
    # Kubernetes: read the scale subresource.
    ep("/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale", "readAppsV1NamespacedDeploymentScale",
       "read scale of the specified Deployment"),
    # GitHub: check whether a gist is starred.
    ep("/gists/{gist_id}/star", "gists/check-is-starred", "Check if a gist is starred"),
    # A candidate's resume (CV) download.
    ep("/candidates/{id}/resume", "getCandidateResume", "Download a candidate's resume"),
    # DNS resolution.
    ep("/dns/resolve", "resolveHostname", "Resolve a hostname to its addresses"),
    # A closing price.
    ep("/stocks/{symbol}/close", "getClosePrice", "Get the closing price of a stock"),
    # Noun uses that need no metadata.
    ep("/posts/{id}"), ep("/tests/{id}/results"), ep("/hr/leave-requests"), ep("/end-users/{id}"),
    ep("/api/posts/{id}/comments"), ep("/api/autocomplete"), ep("/user/starred/{owner}/{repo}"),
    ep(operation_id="closePrice"), ep(operation_id="testResults"), ep(operation_id="endDate"),
    ep(operation_id="postCount"), ep(operation_id="scaleFactor"), ep(operation_id="getPost"),
    ep(summary="Complete list of users"), ep(summary="End date of the trial"),
    ep(summary="Test results for a build"), ep(summary="Close price of a stock"),
)


class HomographActionTests(unittest.TestCase):
    def assertRefused(self, endpoint: Dict[str, Any]) -> None:
        self.assertIsNotNone(read_only_risk(endpoint), endpoint)

    def test_the_round_two_false_negatives_are_refused(self) -> None:
        for path in ROUND_TWO_PATHS:
            with self.subTest(path=path):
                self.assertRefused(ep(path))
                self.assertIsNotNone(concrete_path_risk("GET", fill(path)))
                self.assertIsNotNone(concrete_path_risk("HEAD", fill(path)))
        for operation_id in ROUND_TWO_OPERATION_IDS:
            with self.subTest(operation_id=operation_id):
                self.assertRefused(ep(operation_id=operation_id))
        for summary in ROUND_TWO_SUMMARIES:
            with self.subTest(summary=summary):
                self.assertRefused(ep(summary=summary))

    def test_more_homograph_actions_are_refused(self) -> None:
        for path in MORE_PATHS:
            with self.subTest(path=path):
                self.assertRefused(ep(path))
                self.assertIsNotNone(concrete_path_risk("GET", fill(path)))
        for operation_id in MORE_OPERATION_IDS:
            with self.subTest(operation_id=operation_id):
                self.assertRefused(ep(operation_id=operation_id))
        for summary in MORE_SUMMARIES:
            with self.subTest(summary=summary):
                self.assertRefused(ep(summary=summary))

    def test_a_declared_read_only_post_is_never_weaker(self) -> None:
        for path in ROUND_TWO_PATHS + MORE_PATHS:
            with self.subTest(path=path):
                self.assertIsNotNone(concrete_path_risk("POST", fill(path)))
        # The read evidence that clears a GET does not clear a POST.
        self.assertIsNotNone(read_only_risk(ep("/dns/resolve", "resolveHostname", "Resolve a hostname",
                                                method="POST")))

    def test_reads_stay_reads(self) -> None:
        for endpoint in READ_ENDPOINTS:
            with self.subTest(endpoint=endpoint):
                self.assertIsNone(read_only_risk(endpoint))

    def test_metadata_must_lead_with_a_read_and_name_the_word(self) -> None:
        scale = "/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale"
        for operation_id, summary in (("", ""), ("getDeployment", ""), ("", "Get a deployment"),
                                      ("scaleDeployment", "read scale of the specified Deployment"),
                                      ("readScale", "Scale a deployment"), ("get_/deployments/{name}/scale", ""),
                                      ("", "Scale"), ("scale", "")):
            with self.subTest(operation_id=operation_id, summary=summary):
                self.assertIsNotNone(read_only_risk(ep(scale, operation_id, summary)))
        self.assertIsNone(read_only_risk(ep(scale, "readScale")))
        self.assertIsNone(read_only_risk(ep(scale, "", "Read the scale of a deployment")))
        # resolve with an object it reads; an incident is resolved, not read.
        self.assertIsNotNone(read_only_risk(ep("/dns/resolve", "resolveIncident")))
        self.assertIsNotNone(read_only_risk(ep("/dns/resolve", "", "Resolve the incident")))

    def test_read_evidence_never_clears_a_vocabulary_action(self) -> None:
        for path in ("/payments/{id}/refund", "/cache/purge", "/users/{id}/logout", "/jobs/{id}/run"):
            with self.subTest(path=path):
                self.assertIsNotNone(read_only_risk(ep(path, "getRefundStatus", "Get the refund status")))

    def test_values_filled_into_a_template_are_never_cleared(self) -> None:
        for value in ("close", "resume", "resolve", "scale", "star"):
            with self.subTest(value=value):
                self.assertIsNotNone(concrete_path_risk("GET", "/reports/" + value))
                self.assertIsNotNone(concrete_path_risk("GET", f"/accounts/{value}/x/{value}"))


class SingularResourceTests(unittest.TestCase):
    """R-6: /refund/{id}, /run/{id}, /checkout/{id}."""

    def test_a_singular_resource_with_read_evidence_is_read(self) -> None:
        for path, operation_id in (("/refund/{id}", "getRefund"), ("/run/{id}", "retrieveRun"),
                                   ("/checkout/{id}", "getCheckout")):
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(ep(path, operation_id)))
                self.assertIsNone(read_only_risk(ep(path, "", "Retrieve a " + path.split("/")[1])))

    def test_a_singular_resource_without_read_evidence_is_refused(self) -> None:
        for path in ("/refund/{id}", "/run/{id}", "/checkout/{id}"):
            for operation_id, summary in (("", ""), ("refund", ""), ("getPayment", ""),
                                          ("get_" + path, ""), ("getRefund", "Refund the payment")):
                with self.subTest(path=path, operation_id=operation_id, summary=summary):
                    self.assertIsNotNone(read_only_risk(ep(path, operation_id, summary)))
        # The resource name must be followed by an identifier: the last piece is the action.
        self.assertIsNotNone(read_only_risk(ep("/payments/{id}/refund", "getRefund")))
        self.assertIsNotNone(concrete_path_risk("GET", "/refund/re_1"))


class ConcretePathConsistencyTests(unittest.TestCase):
    """The concrete path gets the decision of the documented template it routes to, and nothing more."""

    CLEARED = ("/apis/apps/v1/namespaces/{namespace}/deployments/{name}/scale", "/gists/{gist_id}/star",
               "/refund/{id}")

    def test_a_cleared_template_clears_its_literal_only(self) -> None:
        url = "http://127.0.0.1:9/apis/apps/v1/namespaces/default/deployments/web/scale"
        self.assertIsNotNone(concrete_request_risk("GET", url, "http://127.0.0.1:9"))
        self.assertIsNone(concrete_request_risk("GET", url, "http://127.0.0.1:9", read_clearances=self.CLEARED))
        self.assertIsNone(concrete_path_risk("GET", "/refund/re_1", read_clearances=self.CLEARED))
        self.assertIsNone(concrete_path_risk("GET", "/gists/g1/star", read_clearances=self.CLEARED))
        for path in ("/apis/apps/v1/namespaces/default/deployments/close/scale/x", "/gists/g1/close",
                     "/gists/star/star", "/refund/purge", "/refund/re_1/close", "/gists/g1/STAR",
                     "/apis/apps/v1/namespaces/default/deployments/web/scale;x=1"):
            with self.subTest(path=path):
                self.assertIsNotNone(concrete_path_risk("GET", path, read_clearances=self.CLEARED))

    def test_a_transport_without_the_specification_refuses_homograph_actions(self) -> None:
        transport = HttpTransport(request_delay=0, request_timeout=1, max_response_bytes=1024, insecure_ssl=False)
        for path in ROUND_TWO_PATHS + ("/gists/{gist_id}/star",):
            with self.subTest(path=path):
                self.assertIsNotNone(transport.read_policy_decision("GET", "http://127.0.0.1:9" + fill(path)))
        cleared = HttpTransport(request_delay=0, request_timeout=1, max_response_bytes=1024, insecure_ssl=False,
                                read_clearances=("/gists/{gist_id}/star",))
        self.assertIsNone(cleared.read_policy_decision("GET", "http://127.0.0.1:9/gists/g1/star"))
        self.assertIsNotNone(cleared.read_policy_decision("GET", "http://127.0.0.1:9/accounts/1/close"))


class _Recorder:
    def __init__(self) -> None:
        self.seen: List[str] = []
        lock = threading.Lock()
        seen = self.seen

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return

            def _answer(self) -> None:
                with lock:
                    seen.append(self.path)
                auth = self.headers.get("Authorization") or ""
                status = 401 if not auth else (403 if "VISITOR" in auth and "1001" in self.path else 200)
                payload = json.dumps({"id": "1001", "owner_id": "1001"}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = do_HEAD = do_POST = _answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _parameters(path: str) -> List[Dict[str, Any]]:
    names = [part[1:-1] for part in path.split("/") if part.startswith("{")]
    return [{"name": name, "in": "path", "required": True, "schema": {"type": "string"}} for name in names]


class LoopbackScanTests(unittest.TestCase):
    """The CLI scan and the Python API send the cleared reads and nothing in an action position."""

    REFUSED = {"/api/accounts/{id}/close": ("", ""), "/api/subscriptions/{id}/resume": ("", ""),
               "/api/incidents/{id}/resolve": ("resolveIncident", ""), "/api/repos/{id}/star": ("", ""),
               "/api/scale/{id}": ("", "")}
    READ = {"/api/deployments/{id}/scale": ("readDeploymentScale", "read scale of the specified Deployment"),
            "/api/gists/{id}/star": ("gists/check-is-starred", "Check if a gist is starred"),
            "/api/refund/{id}": ("getRefund", "Retrieve a refund"),
            "/api/candidates/{id}/resume": ("getCandidateResume", "Retrieve a candidate's resume")}

    def setUp(self) -> None:
        self.recorder = _Recorder()
        self.addCleanup(self.recorder.close)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        paths = {}
        for path, (operation_id, summary) in {**self.REFUSED, **self.READ}.items():
            operation = {"parameters": _parameters(path), "responses": OK}
            if operation_id:
                operation["operationId"] = operation_id
            if summary:
                operation["summary"] = summary
            paths[path] = {"get": operation}
        spec = {"openapi": "3.0.3", "info": {"title": "r1", "version": "1"},
                "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
                "security": [{"bearer": []}], "paths": paths}
        self.spec_path = self.folder / "openapi.json"
        self.spec_path.write_text(json.dumps(spec), encoding="utf-8")
        config = {"identities": IDENTITIES,
                  "bola": {f"GET {path}": {"resource_id_paths": ["id"]} for path in paths}}
        self.config_path = self.folder / "config.json"
        self.config_path.write_text(json.dumps(config), encoding="utf-8")

    def test_the_scan_sends_reads_and_no_homograph_action(self) -> None:
        report_path = self.folder / "report.json"
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = api_sentinel.main(["--spec", str(self.spec_path), "--config", str(self.config_path), "--target",
                                      self.recorder.origin, "--delay", "0", "--workers", "1", "--export-json",
                                      str(report_path), "--output", str(self.folder / "r.html")])
        self.assertEqual(code, 0, err.getvalue())
        for path in self.REFUSED:
            with self.subTest(refused=path):
                concrete = path.replace("{id}", "1001")
                self.assertFalse([seen for seen in self.recorder.seen if seen.split("?")[0] == concrete],
                                 self.recorder.seen)
        for path in self.READ:
            with self.subTest(read=path):
                self.assertTrue([seen for seen in self.recorder.seen if seen == path.replace("{id}", "1001")],
                                self.recorder.seen)
        report = json.loads(report_path.read_text())
        for record in report["results"]:
            if record["endpoint"].split(" ", 1)[1] in self.REFUSED:
                self.assertEqual(record["verdict"], "SKIPPED")
                self.assertEqual(record["evidence"]["requests_attempted"], 0)

    def test_the_python_api_and_the_plan_agree(self) -> None:
        auditor = APISentinelAuditor(str(self.spec_path), self.recorder.origin, request_delay=0,
                                     identities_config=IDENTITIES)
        plan = {item["endpoint"]: item for item in auditor.build_plan()["operations"]}
        for path in self.REFUSED:
            with self.subTest(refused=path):
                self.assertTrue(plan[f"GET {path}"].get("safety_blocked"))
                result = auditor._http_request("GET", self.recorder.origin + path.replace("{id}", "1001"))
                self.assertIsNotNone(result.refusal)
        for path in self.READ:
            with self.subTest(read=path):
                self.assertFalse(plan[f"GET {path}"].get("safety_blocked"))
                result = auditor._http_request("GET", self.recorder.origin + path.replace("{id}", "1001"),
                                               identity_name="owner")
                self.assertIsNone(result.refusal)
        # A value filled into a cleared template is not cleared.
        result = auditor._http_request("GET", self.recorder.origin + "/api/gists/close/star")
        self.assertIsNotNone(result.refusal)
        refused = {path.replace("{id}", "1001") for path in self.REFUSED} | {"/api/gists/close/star"}
        self.assertFalse([seen for seen in self.recorder.seen if seen.split("?")[0] in refused])


class GuardTests(unittest.TestCase):
    """Regression guards of the fix: validation agrees with the scan; a stage prefix stays a target."""

    def test_validation_keeps_a_cleared_literal_and_refuses_a_filled_homograph(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        spec = {"openapi": "3.0.3", "info": {"title": "r1", "version": "1"},
                "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
                "security": [{"bearer": []}],
                "paths": {"/gists/{id}/star": {"get": {"operationId": "checkGistStar",
                                                       "summary": "Check if a gist is starred",
                                                       "parameters": _parameters("/gists/{id}/star"),
                                                       "responses": OK}},
                          "/reports/{kind}": {"get": {"operationId": "getReport",
                                                      "parameters": _parameters("/reports/{kind}"),
                                                      "responses": OK}}}}
        spec_path = Path(folder.name) / "openapi.json"
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        config = {"identities": IDENTITIES,
                  "bola": {"GET /gists/{id}/star": {"resource_id_paths": ["id"]},
                           "GET /reports/{kind}": {"resource_id_paths": ["id"]}},
                  "parameter_values": {"GET /reports/{kind}": {"owner": {"kind": "close"},
                                                               "visitor": {"kind": "summary"}}}}
        config_path = Path(folder.name) / "config.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = api_sentinel.main(["--spec", str(spec_path), "--config", str(config_path), "--validate-config"])
        text = out.getvalue() + err.getvalue()
        self.assertEqual(code, 0, text)
        self.assertIn("parameter_values.GET /reports/{kind}.owner", text)
        self.assertNotIn("GET /gists/{id}/star", text)

    def test_a_bare_homograph_target_segment_is_a_prefix_an_explicit_action_is_not(self) -> None:
        from granttrace.scan_safety import target_path_risk
        for target in ("https://abc.execute-api.example.com/test", "http://127.0.0.1:9/post", "http://127.0.0.1:9/end"):
            with self.subTest(target=target):
                self.assertIsNone(target_path_risk(target))
        for target in ("http://127.0.0.1:9/close-account", "http://127.0.0.1:9/chat.postMessage"):
            with self.subTest(target=target):
                self.assertIsNotNone(target_path_risk(target))


if __name__ == "__main__":
    unittest.main()
