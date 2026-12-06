"""Edge and fail-closed branches of the round-four read policy (RC-1 to RC-3).

Each test pins a branch the main round-four tests do not reach: an operator authorization that keeps
a homograph literal, the per-operation send record for requests it must not count, readback
mappings that cannot own a route, an authorization that cannot take effect in the plan, and three
input guards. Dynamic tests count the requests a 127.0.0.1 server really received.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import granttrace.scan_safety as scan_safety
from granttrace.auditor import APISentinelAuditor
from tests import readonly_round4_support as support


class AuditorEdgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="gt-r4-edges-"))
        self.spec = support.write_spec(self.folder, [
            ("GET", "/gists/{gistId}/star", None, None),                 # homograph, no metadata: WRITE
            ("GET", "/items/{itemId}/delete", "getItemDeletion", "Get the item deletion"),
            ("GET", "/c2/carts/{cartId}", "getCart", "Get one cart"),
            ("POST", "/orders/search", "searchOrders", "Search orders"),
        ])

    def auditor(self, target: str = "http://127.0.0.1:9", **kwargs: Any) -> APISentinelAuditor:
        return APISentinelAuditor(str(self.spec), target, request_delay=0.0,
                                  identities_config=support.identities(["gistId", "itemId", "cartId"]), **kwargs)

    def test_an_authorized_homograph_keeps_its_literal_and_is_sent(self) -> None:
        with support.LoopbackRecorder() as server:
            refused = self.auditor(server.url)
            self.assertNotIn("/gists/{gistId}/star", refused._read_safety_cache.clearances)
            self.assertEqual(0, refused._http_request("GET", server.url + "/gists/1/star").status)
            auditor = self.auditor(server.url, read_authorizations=["GET /gists/{gistId}/star"])
            self.assertIn("/gists/{gistId}/star", auditor._read_safety_cache.clearances)
            self.assertEqual(200, auditor._http_request("GET", server.url + "/gists/1/star").status)
            self.assertEqual([("GET", "/gists/1/star")], server.requests)
            record = auditor.read_authorization_record()
            sent = {item["endpoint"]: item for item in record["unverified_authorized"]}
            self.assertEqual(("operator_authorization", 1),
                             (sent["GET /gists/{gistId}/star"]["authorization_source"],
                              sent["GET /gists/{gistId}/star"]["requests_attempted"]))

    def test_the_send_record_counts_only_documented_read_operations(self) -> None:
        auditor = self.auditor()
        self.assertIsNone(auditor._operation_key_for("GET", "http://other.invalid/c2/carts/1"))
        self.assertIsNone(auditor._operation_key_for("PATCH", "http://127.0.0.1:9/c2/carts/1"))
        self.assertIsNone(auditor._operation_key_for("POST", "http://127.0.0.1:9/orders/other"))
        self.assertIsNone(auditor._operation_key_for("GET", "http://127.0.0.1:9/undocumented/1"))
        self.assertEqual("GET /c2/carts/{cartId}", auditor._operation_key_for("GET", "http://127.0.0.1:9/c2/carts/1"))
        auditor._note_operation_send("GET", "http://other.invalid/c2/carts/1")
        with patch.object(auditor, "_operation_key_for", side_effect=RuntimeError("lookup failed")):
            auditor._note_operation_send("GET", "http://127.0.0.1:9/c2/carts/1")
        self.assertEqual({}, auditor._operation_sends)

    def test_a_readback_mapping_owns_a_route_only_as_a_get_template(self) -> None:
        readbacks = {"PATCH /a": "not a mapping", "PATCH /b": {"method": "PUT", "path": "/nowhere/{id}"},
                     "PATCH /c": {"method": "GET", "path": "nowhere/{id}"},
                     "PATCH /d": {"method": "GET", "path": "/elsewhere/{id}"}}
        auditor = self.auditor(readback_config=readbacks)
        for path in ("/nowhere/1", "/elsewhere/1/x"):
            with self.subTest(path=path):
                self.assertEqual("undocumented_read",
                                 auditor._read_request_risk("GET", "http://127.0.0.1:9" + path)["safety_signal"])
        # The one GET template that matches owns the route and still gets its own (UNKNOWN) decision.
        self.assertEqual("unverified_read",
                         auditor._read_request_risk("GET", "http://127.0.0.1:9/elsewhere/1")["safety_signal"])

    def test_the_plan_marks_an_authorization_that_cannot_take_effect(self) -> None:
        plan = self.auditor(read_authorizations=["GET /items/{itemId}/delete"]).build_plan()
        entry = {e["endpoint"]: e for e in plan["operations"]}["GET /items/{itemId}/delete"]
        self.assertEqual(("WRITE", True, True),
                         (entry["risk_class"], entry["safety_blocked"], entry["authorization_ineffective"]))
        self.assertNotIn("authorization_source", entry)


class ScanSafetyGuardTests(unittest.TestCase):
    def test_an_operation_id_of_separators_only_has_no_method_part(self) -> None:
        for value in ("///", "\\\\", " / "):
            with self.subTest(value=value):
                self.assertEqual("", scan_safety.operation_method_part(value))

    def test_an_invalid_method_is_a_hard_write(self) -> None:
        decision = scan_safety.classify_read_operation({"method": "GE T", "path": "/x", "operation_id": "getX"})
        self.assertEqual(("WRITE", True, False, "invalid_method"),
                         (decision["risk_class"], decision["hard"], decision["operator_clearable"],
                          decision["evidence"]))

    def test_an_unparseable_target_matches_no_path_authorization(self) -> None:
        self.assertFalse(scan_safety.target_path_authorization_matches("http://[::1/x7/delete-all", "/x7/delete-all"))


if __name__ == "__main__":
    unittest.main()
