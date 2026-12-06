"""RC-3: every read operation's authorization source is visible in the plan and the report.

The plan gives each GET, HEAD and declared read-only POST operation its ``risk_class`` and, when the
policy allows it, its ``authorization_source``:

* policy:read_evidence             - consistent read evidence in the operationId (and summary);
* specification_metadata_clearance - specification metadata cleared an action homograph: untrusted
                                     semantic evidence, not a verified proof of no side effects;
* operator_authorization           - an explicit read_authorizations entry;
* operator_blanket                 - --authorize-unverified-reads.

The plan and the JSON report carry a ``read_authorization`` record that itemizes every operation
allowed without the policy's own read evidence, with the requests the transport attempted for it,
and the console lists each one: no unverified read is allowed silently. The HTML report shows the
same list when it is not empty. Every count is checked against a 127.0.0.1 server.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

from granttrace.auditor import APISentinelAuditor
from tests import readonly_round4_support as support

OPERATIONS = [
    ("GET", "/c2/carts/{cartId}", "getCart", "Get one cart"),                          # policy:read_evidence
    ("GET", "/h1/accounts/{accountId}/close", "getAccountClose", "Get the account close"),  # metadata clearance
    ("GET", "/h3/subscriptions/{subId}/resume", "getSubscriptionResume", "Get the subscription resume"),
    ("GET", "/h4/alarms/{alarmId}/fire", "readAlarmFire", "Read the alarm fire"),
    ("GET", "/h5/tasks/{taskId}/complete", "getTaskComplete", "Get task complete"),
    ("GET", "/kb1/carts/{cartId}", "completeCart", "Cart resource"),                   # UNKNOWN
    ("GET", "/kb2/leases/{leaseId}", "payrent", "Lease resource"),                     # UNKNOWN
    ("POST", "/m5/orders", "searchOrders", "Search orders"),                           # READ on metadata (M5)
]
METADATA_CLEARED = ["GET /h1/accounts/{accountId}/close", "GET /h3/subscriptions/{subId}/resume",
                    "GET /h4/alarms/{alarmId}/fire", "GET /h5/tasks/{taskId}/complete"]


class AuthorizationSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="gt-r4-source-"))
        self.spec = support.write_spec(self.folder, OPERATIONS)

    def config(self, **extra: Any) -> Path:
        return support.write_config(self.folder, self.spec,
                                    {"bola": {"POST /m5/orders": {"read_only": True, "body": {"query": "x"}}}, **extra})

    @staticmethod
    def by_endpoint(plan: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        return {entry["endpoint"]: entry for entry in plan["operations"]}

    def test_plan_entries_name_their_authorization_source(self) -> None:
        code, plan, _ = support.dry_run(self.spec, self.config(read_authorizations=["GET /kb1/carts/{cartId}"]),
                                        "http://127.0.0.1:9", "--authorize-unverified-reads")
        self.assertEqual(0, code)
        entries = self.by_endpoint(plan)
        self.assertEqual(("READ", "policy:read_evidence"),
                         (entries["GET /c2/carts/{cartId}"]["risk_class"],
                          entries["GET /c2/carts/{cartId}"]["authorization_source"]))
        for key in METADATA_CLEARED:
            self.assertEqual("specification_metadata_clearance", entries[key]["authorization_source"], key)
        self.assertEqual(("UNKNOWN", "operator_authorization"),
                         (entries["GET /kb1/carts/{cartId}"]["risk_class"],
                          entries["GET /kb1/carts/{cartId}"]["authorization_source"]))
        self.assertEqual("operator_blanket", entries["GET /kb2/leases/{leaseId}"]["authorization_source"])
        self.assertEqual(("READ", "policy:read_evidence"),
                         (entries["POST /m5/orders"]["risk_class"], entries["POST /m5/orders"]["authorization_source"]))

    def test_refused_unknown_entries_have_no_source(self) -> None:
        _, plan, _ = support.dry_run(self.spec, self.config(), "http://127.0.0.1:9")
        entry = self.by_endpoint(plan)["GET /kb1/carts/{cartId}"]
        self.assertEqual(("UNKNOWN", True, "unverified_read"),
                         (entry["risk_class"], entry["safety_blocked"], entry["safety_signal"]))
        self.assertNotIn("authorization_source", entry)
        record = plan["read_authorization"]
        self.assertFalse(record["blanket_authorization"])
        self.assertIn("untrusted", record["specification_metadata_trust"])
        self.assertEqual(sorted(METADATA_CLEARED),
                         sorted(item["endpoint"] for item in record["unverified_authorized"]))

    def test_report_itemizes_every_unverified_read_with_real_send_counts(self) -> None:
        with support.LoopbackRecorder() as server:
            code, report, err = support.scan(server, self.spec,
                                             self.config(read_authorizations=["GET /kb1/carts/{cartId}"]),
                                             "--authorize-unverified-reads")
            record = report["read_authorization"]
            self.assertTrue(record["blanket_authorization"])
            self.assertEqual(["GET /kb1/carts/{cartId}"], record["operator_authorizations"])
            sent = {item["endpoint"]: (item["authorization_source"], item["requests_attempted"])
                    for item in record["unverified_authorized"]}
            self.assertEqual(("operator_authorization", server.hits("/kb1/")), sent["GET /kb1/carts/{cartId}"])
            self.assertEqual(("operator_blanket", server.hits("/kb2/")), sent["GET /kb2/leases/{leaseId}"])
            for key in METADATA_CLEARED:
                self.assertEqual("specification_metadata_clearance", sent[key][0])
                self.assertEqual(server.hits("/" + key.split("/")[1] + "/"), sent[key][1])
            self.assertEqual(4, sent["GET /kb1/carts/{cartId}"][1])
            # Operations allowed on the policy's own read evidence are not in the unverified list.
            self.assertNotIn("GET /c2/carts/{cartId}", sent)
            self.assertNotIn("POST /m5/orders", sent)
            # The console names each one; nothing is authorized silently.
            for key in list(sent):
                self.assertIn(f"Read authorized without read evidence: {key}", err)

    def test_plan_and_scan_agree_on_every_operation(self) -> None:
        with support.LoopbackRecorder() as server:
            config = self.config(read_authorizations=["GET /kb1/carts/{cartId}"])
            _, plan, _ = support.dry_run(self.spec, config, server.url)
            self.assertEqual([], server.requests)
            support.scan(server, self.spec, config)
            for entry in plan["operations"]:
                sent = server.hits("/" + entry["endpoint"].split("/")[1] + "/") > 0
                self.assertEqual(not entry.get("safety_blocked"), sent, entry["endpoint"])

    def test_html_report_lists_unverified_reads_only_when_there_are_some(self) -> None:
        with support.LoopbackRecorder() as server:
            folder = Path(tempfile.mkdtemp(prefix="gt-r4-html-"))
            support.run_cli(["--spec", str(self.spec), "--config", str(self.config()), "--target", server.url,
                             "--delay", "0", "--output", str(folder / "a.html")])
            html = (folder / "a.html").read_text(encoding="utf-8")
            self.assertIn('id="read-authorization"', html)
            self.assertIn("GET /h1/accounts/{accountId}/close", html)
            plain = support.write_spec(folder, [("GET", "/c2/carts/{cartId}", "getCart", "Get one cart")])
            support.run_cli(["--spec", str(plain), "--config", str(support.write_config(folder, plain)),
                             "--target", server.url, "--delay", "0", "--output", str(folder / "b.html")])
            self.assertNotIn('id="read-authorization"', (folder / "b.html").read_text(encoding="utf-8"))

    def test_unmatched_authorization_is_refused_or_reported(self) -> None:
        # The CLI's configuration preflight refuses an entry that names no documented operation.
        code, plan, err = support.dry_run(self.spec, self.config(read_authorizations=["GET /missing/{id}"]),
                                          "http://127.0.0.1:9")
        self.assertEqual((2, {}), (code, plan))
        self.assertIn("names no documented GET, HEAD or POST operation", err)
        # The Python API has no preflight: the record names the entry, which authorizes nothing.
        auditor = APISentinelAuditor(str(self.spec), "http://127.0.0.1:9", request_delay=0.0,
                                     identities_config=support.identities(["cartId"]),
                                     read_authorizations=["GET /missing/{id}"])
        self.assertEqual(["GET /missing/{id}"],
                         auditor.read_authorization_record()["unmatched_operator_authorizations"])


if __name__ == "__main__":
    unittest.main()
