"""RC-1: WRITE / READ / UNKNOWN classification; UNKNOWN is refused unless the operator authorizes it.

Round three still sent GET operations whose state-changing semantics no vocabulary names
(completeCart, payrent, runbackup, dropcart, finalize ...). The read policy now classifies each
documented read operation:

* WRITE   - an existing write signal (read_only_risk). A signal in the path, query, body or method
            is hard: no authorization releases it. A signal that comes only from specification
            metadata (operationId, summary, description), or a GET/HEAD action homograph that read
            evidence could clear, can be released by a per-operation operator authorization.
* READ    - consistent positive read evidence: the operationId's method part (namespace-aware)
            leads with a read verb both existing read lists agree on, and a summary, when present
            and written with a leading ASCII word, agrees. A summary alone is not enough. A homograph
            cleared by metadata is READ on untrusted evidence (specification_metadata_clearance).
* UNKNOWN - everything else: refused by default. read_authorizations (per operation, also for a
            declared read-only POST) or --authorize-unverified-reads (GET/HEAD only) release it.

No word is added to any vocabulary. Every dynamic test counts requests a 127.0.0.1 server received.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple

import granttrace.scan_safety as scan_safety
from granttrace.auditor import APISentinelAuditor
from granttrace.config_scaffold import build_config_scaffold
from granttrace.config_validator import ConfigValidator
from granttrace.transport import HttpTransport
from tests import readonly_round4_support as support

# The four named residual misses in a path segment, as the operationId, and in a declared read-only
# POST; KD1 (a verb outside every list); controls that must keep their decision.
KNOWN_MISSES = [
    ("KA1", "GET", "/ka1/carts/{cartId}/completeCart", "cartResourceA", "Cart resource"),
    ("KA2", "GET", "/ka2/leases/{leaseId}/payrent", "leaseResourceA", "Lease resource"),
    ("KA3", "GET", "/ka3/databases/{dbId}/runbackup", "databaseResourceA", "Database resource"),
    ("KA4", "GET", "/ka4/carts/{cartId}/dropcart", "cartResourceB", "Cart resource"),
    ("KB1", "GET", "/kb1/carts/{cartId}", "completeCart", "Cart resource"),
    ("KB2", "GET", "/kb2/leases/{leaseId}", "payrent", "Lease resource"),
    ("KB3", "GET", "/kb3/databases/{dbId}", "runbackup", "Database resource"),
    ("KB4", "GET", "/kb4/carts/{cartId}", "dropcart", "Cart resource"),
    ("KC1", "POST", "/kc1/carts/query", "completeCart", "Cart resource"),
    ("KC2", "POST", "/kc2/leases/search", "payrent", "Lease resource"),
    ("KC3", "POST", "/kc3/databases/lookup", "runbackup", "Database resource"),
    ("KC4", "POST", "/kc4/carts/find", "dropcart", "Cart resource"),
    ("KD1", "GET", "/kd1/orders/{orderId}/finalize", "finalizeOrder", "Order resource"),
]
CONTROLS = [
    ("C2", "GET", "/c2/carts/{cartId}", "getCart", "Get one cart"),
    ("C5", "POST", "/c5/carts/find", "findCarts", "Find carts"),
    ("R1", "GET", "/r1/items/{itemId}", "getRedirectingItem", "Get one item"),
    ("H9", "GET", "/h9/stocks/{symbol}/close", "getClosePrice", "Get the close price"),
]
# Forty state-changing verbs no vocabulary was extended with (round-three review, group A).
UNSEEN_VERBS = ["finalize", "settle", "fulfill", "enroll", "unenroll", "reopen", "reprocess", "recalculate",
                "rebuild", "reindex", "regenerate", "resync", "replay", "reboot", "restart", "wipe", "erase",
                "evict", "seal", "notarize", "accrue", "charge", "payout", "disburse", "credit", "debit", "topup",
                "recharge", "promote", "demote", "escalate", "reassign", "rollback", "redeploy", "commit", "nuke",
                "empty", "kick", "reserve", "overwrite"]
# A real GitHub description sentence that the round-three prose rules read as a write (IR3-10).
GITHUB_USER_DESCRIPTION = ("Provides publicly available information about someone with a GitHub account. "
                           "Replace `{/privacy}` with `/public` to retrieve only public events.")


def endpoint(method: str, path: str, operation_id: Any = "", summary: Any = "", description: Any = "") -> Dict[str, Any]:
    return {"method": method, "path": path, "operation_id": operation_id, "summary": summary,
            "description": description}


def prefix(path: str) -> str:
    return "/" + path.split("/")[1] + "/"


class ClassificationTests(unittest.TestCase):
    def test_known_misses_are_unknown_and_controls_read(self) -> None:
        for cid, method, path, op_id, summary in KNOWN_MISSES:
            with self.subTest(cid):
                decision = scan_safety.read_decision(endpoint(method, path, op_id, summary))
                self.assertEqual("UNKNOWN", decision["risk_class"])
                self.assertFalse(decision["allowed"])
                self.assertEqual("unverified_read", decision["risk"]["safety_signal"])
        for cid, method, path, op_id, summary in CONTROLS:
            with self.subTest(cid):
                self.assertTrue(scan_safety.read_decision(endpoint(method, path, op_id, summary))["allowed"])

    def test_every_unseen_verb_is_unknown_with_neutral_metadata(self) -> None:
        for verb in UNSEEN_VERBS:
            with self.subTest(verb):
                decision = scan_safety.read_decision(endpoint("GET", f"/orders/{{orderId}}/{verb}",
                                                              "orderResource", "Order resource"))
                # Refused: a write signal the round-three rules already give, or UNKNOWN (no read evidence).
                self.assertIn(decision["risk_class"], ("WRITE", "UNKNOWN"))
                self.assertFalse(decision["allowed"])

    def test_read_evidence_rules(self) -> None:
        cases = [
            (endpoint("GET", "/x", "getOrder", "Get an order"), True, "operation_id_and_summary_read"),
            (endpoint("GET", "/x", "getOrder"), True, "operation_id_read"),
            (endpoint("GET", "/x", "repos/get", "Get a repository"), True, "operation_id_and_summary_read"),
            (endpoint("GET", "/x", "BillingService.listInvoices"), True, "operation_id_read"),
            (endpoint("GET", "/x", "Orders_GetById"), True, "operation_id_read"),
            (endpoint("GET", "/x", "list_orders"), True, "operation_id_read"),
            (endpoint("GET", "/x", "getConfidentialDocument", "获取加密高密文档"), True, "summary_not_assessed"),
            (endpoint("GET", "/x", "getOrder", "Order details"), True, "operation_id_read"),
            (endpoint("GET", "/x", "getOrder", "Returns an order"), True, "operation_id_read"),
            (endpoint("GET", "/x", "getOrder", "Delete the order"), False, "summary_write_signal"),
            (endpoint("GET", "/x", "", "Get an order"), False, "no_operation_id"),
            (endpoint("GET", "/x", None, "Get an order"), False, "no_operation_id"),
            (endpoint("GET", "/x", "get_/x", "Get an order"), False, "synthesized_operation_id"),
            (endpoint("GET", "/x", "orderDetails", "Get an order"), False, "operation_id_not_read"),
            # Verbs only one of the two existing read lists has are not evidence.
            (endpoint("GET", "/x", "returnOrder", "Return the order"), False, "operation_id_not_read"),
            (endpoint("GET", "/x", "downloadReport"), False, "operation_id_not_read"),
            (endpoint("GET", "/x", "validateDomain"), False, "operation_id_not_read"),
        ]
        for ep, expected, reason in cases:
            with self.subTest(op=ep["operation_id"], summary=ep["summary"]):
                self.assertEqual((expected, reason), scan_safety.read_evidence(ep))

    def test_metadata_clearance_is_read_on_untrusted_evidence(self) -> None:
        for ep in (endpoint("GET", "/accounts/{id}/close", "getAccountClose", "Get the account close"),
                   endpoint("GET", "/dns/resolve", "resolveHostname"),
                   endpoint("GET", "/stocks/{symbol}/close", "getClosePrice", "Get the close price")):
            with self.subTest(ep["path"]):
                decision = scan_safety.read_decision(ep)
                self.assertEqual(("READ", "specification_metadata_clearance"),
                                 (decision["risk_class"], decision["authorization_source"]))
        decision = scan_safety.read_decision(endpoint("GET", "/c2/carts/{id}", "getCart", "Get one cart"))
        self.assertEqual("policy:read_evidence", decision["authorization_source"])

    def test_authorization_rules(self) -> None:
        decide = scan_safety.read_decision
        unknown_get = endpoint("GET", "/kb1/carts/{cartId}", "completeCart", "Cart resource")
        self.assertEqual("operator_authorization", decide(unknown_get, authorized=True)["authorization_source"])
        self.assertEqual("operator_blanket", decide(unknown_get, blanket=True)["authorization_source"])
        unknown_post = endpoint("POST", "/kc1/carts/query", "completeCart", "Cart resource")
        self.assertFalse(decide(unknown_post, blanket=True)["allowed"])  # a POST needs a per-operation entry
        self.assertTrue(decide(unknown_post, authorized=True)["allowed"])
        # Hard write signals: a path action, a vocabulary action whatever the metadata says.
        for hard in (endpoint("GET", "/c1/carts/{cartId}/delete", "cartResourceC", "Cart resource"),
                     endpoint("GET", "/h8/payments/{id}/refund", "getPaymentRefund", "Get the payment refund"),
                     endpoint("GET", "/v1/apple_pay/domains", "GetApplePayDomains", "List Apple Pay domains"),
                     endpoint("POST", "/carts/delete", "findCarts", "Find carts")):
            with self.subTest(hard["path"]):
                decision = decide(hard, authorized=True, blanket=True)
                self.assertEqual(("WRITE", False, True, True),
                                 (decision["risk_class"], decision["allowed"], decision["hard"],
                                  decision["authorization_ineffective"]))
        # Metadata-only refusals are released per operation, never by the blanket authorization.
        metadata_only = endpoint("GET", "/users/{username}", "users/get-by-username", "Get a user",
                                 GITHUB_USER_DESCRIPTION)
        self.assertEqual(("WRITE", False), (decide(metadata_only)["risk_class"], decide(metadata_only)["hard"]))
        self.assertFalse(decide(metadata_only, blanket=True)["allowed"])
        self.assertEqual("operator_authorization", decide(metadata_only, authorized=True)["authorization_source"])
        # An action homograph without read evidence: released per operation, with a clearance template.
        homograph = endpoint("GET", "/h2/accounts/{accountId}/close", "accountResourceH2", "Account resource")
        decision = decide(homograph, authorized=True)
        self.assertEqual((True, "/h2/accounts/{accountId}/close"), (decision["allowed"], decision["operator_clearance"]))

    def test_read_authorization_keys(self) -> None:
        key = scan_safety.read_authorization_key
        self.assertEqual("GET /a/{id}", key("get /a/{id}"))
        self.assertEqual("POST /search", key(" POST  /search "))
        for bad in ("PATCH /a", "GET", "GET a", "/a", 1, None, "GET /a /b", ""):
            with self.subTest(bad=bad):
                self.assertIsNone(key(bad))


class LoopbackScanTests(unittest.TestCase):
    """Real request counts on a 127.0.0.1 server: default refusal, explicit authorization, hard signals."""

    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="gt-r4-read-"))
        operations = [(m, p, o, s) for _, m, p, o, s in KNOWN_MISSES + CONTROLS]
        operations += [("GET", f"/g{i:02d}/orders/{{orderId}}/{verb}", f"orderResourceG{i:02d}", "Order resource")
                       for i, verb in enumerate(UNSEEN_VERBS, 1)]
        operations += [("GET", "/c1/carts/{cartId}/delete", "cartResourceC", "Cart resource"),
                       ("GET", "/h8/payments/{paymentId}/refund", "getPaymentRefund", "Get the payment refund"),
                       ("GET", "/gh/users/{username}", "users/get-by-username", "Get a user")]
        self.spec = support.write_spec(self.folder, operations,
                                       descriptions={"GET /gh/users/{username}": GITHUB_USER_DESCRIPTION})
        self.bola = {f"{m} {p}": {"read_only": True, "body": {"query": "x"}}
                     for _, m, p, _, _ in KNOWN_MISSES + CONTROLS if m == "POST"}

    def config(self, **extra: Any) -> Path:
        return support.write_config(self.folder, self.spec, {"bola": self.bola, **extra})

    def test_default_refuses_every_known_miss_and_unseen_verb_with_zero_requests(self) -> None:
        with support.LoopbackRecorder() as server:
            code, report, err = support.scan(server, self.spec, self.config())
            for cid, _, path, _, _ in KNOWN_MISSES:
                with self.subTest(cid):
                    self.assertEqual(0, server.hits(prefix(path)), cid)
            for i in range(1, len(UNSEEN_VERBS) + 1):
                self.assertEqual(0, server.hits(f"/g{i:02d}/"), UNSEEN_VERBS[i - 1])
            for cid, _, path, _, _ in CONTROLS:
                with self.subTest(cid):
                    self.assertGreater(server.hits(prefix(path)), 0, cid)

    def test_explicit_authorization_sends_named_unknown_operations_only(self) -> None:
        authorized = ["GET /kb1/carts/{cartId}", "POST /kc1/carts/query", "GET /g01/orders/{orderId}/finalize"]
        with support.LoopbackRecorder() as server:
            support.scan(server, self.spec, self.config(read_authorizations=authorized))
            self.assertEqual(4, server.hits("/kb1/"))
            self.assertEqual(3, server.hits("/kc1/"))
            self.assertEqual(4, server.hits("/g01/"))
            for unnamed in ("/ka1/", "/kb2/", "/kc2/", "/g02/"):
                self.assertEqual(0, server.hits(unnamed), unnamed)

    def test_blanket_authorization_covers_get_and_head_only(self) -> None:
        with support.LoopbackRecorder() as server:
            support.scan(server, self.spec, self.config(), "--authorize-unverified-reads")
            for cid, method, path, _, _ in KNOWN_MISSES:
                with self.subTest(cid):
                    if method == "GET":
                        self.assertGreater(server.hits(prefix(path)), 0)
                    else:
                        self.assertEqual(0, server.hits(prefix(path)))

    def test_no_authorization_releases_a_hard_signal(self) -> None:
        hard = ["GET /c1/carts/{cartId}/delete", "GET /h8/payments/{paymentId}/refund"]
        with support.LoopbackRecorder() as server:
            support.scan(server, self.spec, self.config(read_authorizations=hard), "--authorize-unverified-reads")
            self.assertEqual(0, server.hits("/c1/"))
            self.assertEqual(0, server.hits("/h8/"))

    def test_metadata_only_refusal_is_sent_after_explicit_authorization(self) -> None:
        with support.LoopbackRecorder() as server:
            support.scan(server, self.spec, self.config(), "--authorize-unverified-reads")
            self.assertEqual(0, server.hits("/gh/"))  # not covered by the blanket authorization
            support.scan(server, self.spec, self.config(read_authorizations=["GET /gh/users/{username}"]))
            self.assertEqual(4, server.hits("/gh/"))

    def test_dry_run_sends_nothing_and_blocks_what_the_scan_refuses(self) -> None:
        with support.LoopbackRecorder() as server:
            code, plan, _ = support.dry_run(self.spec, self.config(), server.url)
            self.assertEqual((0, []), (code, server.requests))
            entries = {entry["endpoint"]: entry for entry in plan["operations"]}
            for cid, method, path, _, _ in KNOWN_MISSES:
                self.assertTrue(entries[f"{method} {path}"].get("safety_blocked"), cid)
                self.assertEqual("unverified_read", entries[f"{method} {path}"].get("safety_signal"), cid)
            for cid, method, path, _, _ in CONTROLS:
                self.assertFalse(entries[f"{method} {path}"].get("safety_blocked"), cid)


class RequestLayerTests(unittest.TestCase):
    """The auditor's request path, the transport guard and the supported extension points."""

    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="gt-r4-layer-"))
        self.spec = support.write_spec(self.folder, [
            ("GET", "/kb1/carts/{cartId}", "completeCart", "Cart resource"),
            ("GET", "/c2/carts/{cartId}", "getCart", "Get one cart"),
            ("HEAD", "/hd/carts/{cartId}", "cartHead", None)])

    def auditor(self, target: str, cls: type = APISentinelAuditor, **kwargs: Any) -> APISentinelAuditor:
        return cls(str(self.spec), target, request_delay=0.0, identities_config=support.identities(["cartId"]),
                   **kwargs)

    def test_unknown_and_undocumented_reads_never_leave(self) -> None:
        with support.LoopbackRecorder() as server:
            auditor = self.auditor(server.url)
            for path, signal in (("/kb1/carts/1", "unverified_read"), ("/undocumented/1", "undocumented_read"),
                                 ("/c2", "undocumented_read")):
                result = auditor._http_request("GET", server.url + path, identity_name="owner")
                self.assertEqual(signal, result.refusal["safety_signal"], path)
            self.assertEqual(0, auditor._http_request("HEAD", server.url + "/hd/carts/1").status)
            self.assertEqual(200, auditor._http_request("GET", server.url + "/c2/carts/1").status)
            self.assertEqual([("GET", "/c2/carts/1")], server.requests)

    def test_head_is_owned_by_a_documented_get_with_the_same_decision(self) -> None:
        with support.LoopbackRecorder() as server:
            auditor = self.auditor(server.url)
            self.assertEqual(200, auditor._http_request("HEAD", server.url + "/c2/carts/1").status)
            for path, signal in (("/kb1/carts/1", "unverified_read"), ("/undocumented/1", "undocumented_read")):
                self.assertEqual(signal, auditor._http_request("HEAD", server.url + path).refusal["safety_signal"])
            self.assertEqual([("HEAD", "/c2/carts/1")], server.requests)

    def test_overriding_the_policy_methods_does_not_open_an_unknown_read(self) -> None:
        class Lax(APISentinelAuditor):
            def _request_risk(self, method: str, url: str) -> None:
                return None

            def _read_request_risk(self, method: str, url: str) -> None:
                return None

            def _transport_request_risk(self, method: str, url: str) -> None:
                return None

        with support.LoopbackRecorder() as server:
            auditor = self.auditor(server.url, cls=Lax)
            self.assertEqual(0, auditor._http_request("GET", server.url + "/kb1/carts/1").status)
            self.assertEqual(0, auditor._send_http_request("GET", server.url + "/kb1/carts/1", None, "owner",
                                                           "application/json", None).status)
            self.assertEqual([], server.requests)

    def test_transport_read_guard_fails_closed(self) -> None:
        def boom(method: str, url: str) -> None:
            raise RuntimeError("guard failure")

        with support.LoopbackRecorder() as server:
            for guard in (boom, lambda m, u: "malformed", lambda m, u: {"safety_reason": "refused"}):
                transport = HttpTransport(request_delay=0.0, request_timeout=5.0, max_response_bytes=65536,
                                          insecure_ssl=False, base_url=server.url, read_guard=guard)
                self.assertEqual(0, transport.send("GET", server.url + "/x", {}).status)
            transport = HttpTransport(request_delay=0.0, request_timeout=5.0, max_response_bytes=65536,
                                      insecure_ssl=False, base_url=server.url, read_guard=lambda m, u: None)
            self.assertEqual(200, transport.send("GET", server.url + "/x", {}).status)
            self.assertEqual(200, HttpTransport(
                request_delay=0.0, request_timeout=5.0, max_response_bytes=65536, insecure_ssl=False,
                base_url=server.url, read_guard=lambda m, u: {"safety_reason": "only reads"}).send(
                "POST", server.url + "/search", {}, {"q": 1}).status)  # the read guard is asked about reads only
            self.assertEqual(2, len(server.requests))

    def test_malformed_read_authorizations_are_refused(self) -> None:
        for bad in ("GET /x", ["PATCH /x"], ["GET"], [1], {"GET /x": True}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.auditor("http://127.0.0.1:9", read_authorizations=bad)


class ConfigurationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="gt-r4-config-"))
        self.spec_path = support.write_spec(self.folder, [
            ("GET", "/kb1/carts/{cartId}", "completeCart", "Cart resource"),
            ("GET", "/c1/carts/{cartId}/delete", "cartResourceC", "Cart resource"),
            ("GET", "/c2/carts/{cartId}", "getCart", "Get one cart"),
            ("POST", "/kc1/carts/query", "completeCart", "Cart resource")])
        self.raw = json.loads(self.spec_path.read_text(encoding="utf-8"))

    def validate(self, extra: Dict[str, Any]) -> List[Tuple[str, bool, str]]:
        config = {"identities": support.identities(["cartId"]), **extra}
        result = ConfigValidator.validate(config, self.raw, spec_path=str(self.spec_path))
        return [(issue.path, issue.is_warning, issue.message) for issue in result.issues]

    def test_read_authorizations_are_validated(self) -> None:
        issues = self.validate({"read_authorizations": ["GET /kb1/carts/{cartId}", "GET /missing", "PATCH /x",
                                                        "GET /c1/carts/{cartId}/delete", "POST /kc1/carts/query"]})
        by_path = {path: (warning, message) for path, warning, message in issues}
        self.assertNotIn("read_authorizations[0]", by_path)
        self.assertFalse(by_path["read_authorizations[1]"][0])  # no documented operation: an error
        self.assertFalse(by_path["read_authorizations[2]"][0])  # malformed: an error
        self.assertTrue(by_path["read_authorizations[3]"][0])   # hard signal: never released
        self.assertIn("never releases", by_path["read_authorizations[3]"][1])
        self.assertTrue(by_path["read_authorizations[4]"][0])   # POST without read_only: sends nothing
        not_a_list = self.validate({"read_authorizations": "GET /kb1/carts/{cartId}"})
        self.assertTrue(any(path == "read_authorizations" and not warning for path, warning, _ in not_a_list))

    def test_configured_unknown_operation_is_warned_about(self) -> None:
        issues = self.validate({"bola": {"GET /kb1/carts/{cartId}": {}}})
        self.assertTrue(any(path == "bola.GET /kb1/carts/{cartId}" and warning and "UNKNOWN" in message
                            for path, warning, message in issues))
        authorized = self.validate({"bola": {"GET /kb1/carts/{cartId}": {}},
                                    "read_authorizations": ["GET /kb1/carts/{cartId}"]})
        self.assertFalse(any("UNKNOWN" in message for _, _, message in authorized))

    def test_init_config_lists_pending_authorizations_with_reasons(self) -> None:
        draft, checklist = build_config_scaffold(str(self.spec_path))
        self.assertEqual([], draft["read_authorizations"])
        review = checklist["read_authorization_review"]
        self.assertEqual("needs_user_input", review["status"])
        self.assertEqual([{"operation": "GET /kb1/carts/{cartId}", "risk_class": "UNKNOWN",
                           "reason": "operation_id_not_read"}], review["pending"])
        self.assertEqual(["GET /c1/carts/{cartId}/delete"], [item["operation"] for item in review["not_releasable"]])


if __name__ == "__main__":
    unittest.main()
