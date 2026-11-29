"""Targeted remediation tests for the round-four independent review findings.

Covers:
* F-R4-01: specification_metadata_clearance requires consistent positive read evidence (never a
           summary alone, an inconsistent summary, an unseen non-read operationId, a bare homograph
           operationId, or an excluded verb).
* F-R4-02: HEAD requests allowed through a GET-only documented route increment that GET operation's
           requests_attempted in read_authorization.unverified_authorized.

Every dynamic check counts requests received by a 127.0.0.1 server.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

import core.scan_safety as scan_safety
from core.auditor import APISentinelAuditor
from tests import readonly_round4_support as support

ADVERSARIAL_HOMOGRAPHS = [
    ("A1", "GET", "/ea1/accounts/{id}/close", "", "Get account close", "no_operation_id"),
    ("A2", "GET", "/ea2/accounts/{id}/close", "finalizeAccount", "Get account close", "operation_id_not_read"),
    ("A3", "GET", "/ea3/accounts/{id}/close", "getAccountClose", "Finalize the account", "summary_not_read"),
    ("A4", "GET", "/ea4/refund/{id}", "", "Get refund", "no_operation_id"),
    ("A5", "GET", "/ea5/accounts/{id}", "close", "Get close", "operation_id_not_read"),
    ("A6", "GET", "/ea6/accounts/{id}/close", "", "Download account close", "no_operation_id"),
    ("A7", "GET", "/ea7/accounts/{id}/close", "downloadAccountClose", "Download account close",
     "operation_id_not_read"),
    ("A8", "GET", "/ea8/dns/resolve", "resolveHostname", "Finalize the hostname", "operation_id_not_read"),
    ("A9", "GET", "/ea9/accounts/{id}/close", "resolveHostname", "Get account close", "operation_id_not_read"),
    ("A10", "GET", "/ea10/candidates/{id}/resume", "getCandidateResume", "Download a candidate's resume",
     "summary_not_read"),
    ("GH_STAR_NO_OPID", "GET", "/gists/{gist_id}/star", "", "Check if a gist is starred", "no_operation_id"),
]

CONSISTENT_CLEARANCES = [
    ("H1", "GET", "/h1/accounts/{id}/close", "getAccountClose", "Get the account close"),
    ("H3", "GET", "/h3/subscriptions/{id}/resume", "getSubscriptionResume", "Get the subscription resume"),
    ("H4", "GET", "/h4/alarms/{id}/fire", "readAlarmFire", "Read the alarm fire"),
    ("H5", "GET", "/h5/tasks/{id}/complete", "getTaskComplete", "Get task complete"),
    ("H9", "GET", "/h9/stocks/{id}/close", "getClosePrice", "Get the close price"),
    ("GH_STAR", "GET", "/gists/{id}/star", "gists/check-is-starred", "Check if a gist is starred"),
    ("DNS_BARE", "GET", "/dns/resolve", "resolveHostname", ""),
    ("DNS_CLAUSE", "GET", "/dns/resolve", "resolveHostname", "Resolve a hostname to its addresses"),
    ("DNS_READ", "GET", "/dns/resolve", "resolveHostname", "Get the resolved hostname"),
    ("DNS_CJK", "GET", "/dns/resolve", "resolveHostname", "解析主机名"),
]


def _ep(method: str, path: str, operation_id: Any = "", summary: Any = "", description: Any = "") -> Dict[str, Any]:
    return {"method": method, "path": path, "operation_id": operation_id, "summary": summary,
            "description": description}


class MetadataClearanceConsistencyTests(unittest.TestCase):
    """F-R4-01: metadata homograph clearances never bypass the consistent read-evidence requirement."""

    def test_inconsistent_or_summary_only_homographs_are_unknown_and_refused(self) -> None:
        for cid, method, path, op_id, summary, expected_evidence in ADVERSARIAL_HOMOGRAPHS:
            with self.subTest(cid=cid):
                decision = scan_safety.read_decision(_ep(method, path, op_id, summary))
                self.assertEqual("UNKNOWN", decision["risk_class"], cid)
                self.assertFalse(decision["allowed"], cid)
                self.assertEqual("unverified_read", decision["risk"]["safety_signal"], cid)
                self.assertEqual(expected_evidence, decision["evidence"], cid)
                self.assertIsNone(decision["authorization_source"], cid)

    def test_consistent_homograph_clearances_stay_read_on_untrusted_metadata(self) -> None:
        for cid, method, path, op_id, summary in CONSISTENT_CLEARANCES:
            with self.subTest(cid=cid):
                decision = scan_safety.read_decision(_ep(method, path, op_id, summary))
                self.assertEqual(("READ", True, "specification_metadata_clearance"),
                                 (decision["risk_class"], decision["allowed"], decision["authorization_source"]), cid)

    def test_default_scan_sends_zero_requests_to_summary_only_or_inconsistent_homographs(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-fr401-"))
        ops = [(m, p, o or None, s or None) for _, m, p, o, s, _ in ADVERSARIAL_HOMOGRAPHS[:6]]
        ops += [
            ("GET", "/ea1/accounts/{id}/{view}", "getAccountView", "Get an account view"),
            ("GET", "/c2/carts/{id}", "getCart", "Get one cart"),
            ("GET", "/h1/accounts/{id}/close", "getAccountClose", "Get the account close"),
        ]
        spec = support.write_spec(folder, ops)
        cfg = support.write_config(folder, spec, {
            "identities": support.identities(["id"]),
            "parameter_values": {
                "GET /ea1/accounts/{id}/{view}": {"owner": {"view": "close"}, "visitor": {"view": "close"}},
            },
        })
        with support.LoopbackRecorder() as server:
            dry_code, plan, _ = support.dry_run(spec, cfg, server.url)
            self.assertEqual((0, []), (dry_code, server.requests))
            code, report, _ = support.scan(server, spec, cfg)
            self.assertEqual(0, code)
            for cid, _, path, *_ in ADVERSARIAL_HOMOGRAPHS[:6]:
                pref = "/" + path.split("/")[1] + "/"
                with self.subTest(cid=cid):
                    self.assertEqual(0, server.hits(pref), cid)
            self.assertEqual(4, server.hits("/c2/"))
            self.assertEqual(4, server.hits("/h1/"))
            auditor = APISentinelAuditor(str(spec), server.url, request_delay=0.0,
                                         identities_config=support.identities(["id"]))
            self.assertNotIn("/ea1/accounts/{id}/close", auditor._read_safety_cache.clearances)
            refused = auditor._http_request("GET", server.url + "/ea1/accounts/1001/close", identity_name="owner")
            self.assertIsNotNone(refused.refusal)

    def test_explicit_or_blanket_authorization_releases_unknown_homograph_and_records_sends(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-fr401-auth-"))
        ep = _ep("GET", "/ea1/accounts/{id}/close", "", "Get account close")
        self.assertEqual((True, "/ea1/accounts/{id}/close"),
                         (scan_safety.read_decision(ep, authorized=True)["allowed"],
                          scan_safety.read_decision(ep, authorized=True)["operator_clearance"]))
        self.assertEqual((True, "/ea1/accounts/{id}/close"),
                         (scan_safety.read_decision(ep, blanket=True)["allowed"],
                          scan_safety.read_decision(ep, blanket=True)["operator_clearance"]))
        spec = support.write_spec(folder, [("GET", "/ea1/accounts/{id}/close", None, "Get account close")])
        with support.LoopbackRecorder() as server:
            cfg = support.write_config(folder, spec, {"read_authorizations": ["GET /ea1/accounts/{id}/close"]})
            code, report, _ = support.scan(server, spec, cfg)
            self.assertEqual(0, code)
            self.assertEqual(4, server.hits("/ea1/"))
            unverified = {i["endpoint"]: i for i in report["read_authorization"]["unverified_authorized"]}
            self.assertEqual(("operator_authorization", 4),
                             (unverified["GET /ea1/accounts/{id}/close"]["authorization_source"],
                              unverified["GET /ea1/accounts/{id}/close"]["requests_attempted"]))
        with support.LoopbackRecorder() as server:
            cfg_blanket = support.write_config(folder, spec)
            code, report, _ = support.scan(server, spec, cfg_blanket, "--authorize-unverified-reads")
            self.assertEqual(0, code)
            self.assertEqual(4, server.hits("/ea1/"))
            unverified = {i["endpoint"]: i for i in report["read_authorization"]["unverified_authorized"]}
            self.assertEqual(("operator_blanket", 4),
                             (unverified["GET /ea1/accounts/{id}/close"]["authorization_source"],
                              unverified["GET /ea1/accounts/{id}/close"]["requests_attempted"]))


class HeadSendAttributionTests(unittest.TestCase):
    """F-R4-02: HEAD requests sent via a GET-only documented route are counted in unverified_authorized."""

    def test_head_on_authorized_get_only_route_records_send_count(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-fr402-"))
        spec = support.write_spec(folder, [
            ("GET", "/items/{id}", "itemResource", "Item resource"),
            ("GET", "/h1/accounts/{id}/close", "getAccountClose", "Get the account close"),
        ])
        with support.LoopbackRecorder() as server:
            auditor = APISentinelAuditor(
                str(spec), server.url, request_delay=0.0,
                identities_config=support.identities(["id"]),
                read_authorizations=["GET /items/{id}"],
            )
            res1 = auditor._http_request("HEAD", server.url + "/items/1001", identity_name="owner")
            res2 = auditor._http_request("HEAD", server.url + "/h1/accounts/1001/close", identity_name="owner")
            self.assertIsNone(res1.refusal)
            self.assertIsNone(res2.refusal)
            self.assertEqual([("HEAD", "/items/1001"), ("HEAD", "/h1/accounts/1001/close")], server.requests)
            unverified = {
                item["endpoint"]: item
                for item in auditor.read_authorization_record()["unverified_authorized"]
            }
            self.assertEqual(("operator_authorization", 1),
                             (unverified["GET /items/{id}"]["authorization_source"],
                              unverified["GET /items/{id}"]["requests_attempted"]))
            self.assertEqual(("specification_metadata_clearance", 1),
                             (unverified["GET /h1/accounts/{id}/close"]["authorization_source"],
                              unverified["GET /h1/accounts/{id}/close"]["requests_attempted"]))
            self.assertIsNone(auditor._operation_key_for("HEAD", server.url + "/undocumented"))

        with support.LoopbackRecorder() as server:
            blanket_auditor = APISentinelAuditor(
                str(spec), server.url, request_delay=0.0,
                identities_config=support.identities(["id"]),
                authorize_unverified_reads=True,
            )
            res = blanket_auditor._http_request("HEAD", server.url + "/items/1001", identity_name="owner")
            self.assertIsNone(res.refusal)
            self.assertEqual([("HEAD", "/items/1001")], server.requests)
            unverified = {
                item["endpoint"]: item
                for item in blanket_auditor.read_authorization_record()["unverified_authorized"]
            }
            self.assertEqual(("operator_blanket", 1),
                             (unverified["GET /items/{id}"]["authorization_source"],
                              unverified["GET /items/{id}"]["requests_attempted"]))

    def test_head_prefers_documented_head_route_when_both_get_and_head_exist(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-fr402-both-"))
        spec = support.write_spec(folder, [
            ("GET", "/both/{id}", "bothGetResource", "Both resource"),
            ("HEAD", "/both/{id}", "bothHeadResource", "Both resource"),
        ])
        with support.LoopbackRecorder() as server:
            auditor = APISentinelAuditor(
                str(spec), server.url, request_delay=0.0,
                identities_config=support.identities(["id"]),
                authorize_unverified_reads=True,
            )
            res_head = auditor._http_request("HEAD", server.url + "/both/1001", identity_name="owner")
            self.assertIsNone(res_head.refusal)
            unverified = {
                item["endpoint"]: item["requests_attempted"]
                for item in auditor.read_authorization_record()["unverified_authorized"]
            }
            self.assertEqual(1, unverified["HEAD /both/{id}"])
            self.assertEqual(0, unverified["GET /both/{id}"])
            res_get = auditor._http_request("GET", server.url + "/both/1001", identity_name="owner")
            self.assertIsNone(res_get.refusal)
            unverified = {
                item["endpoint"]: item["requests_attempted"]
                for item in auditor.read_authorization_record()["unverified_authorized"]
            }
            self.assertEqual(1, unverified["HEAD /both/{id}"])
            self.assertEqual(1, unverified["GET /both/{id}"])


if __name__ == "__main__":
    unittest.main()
