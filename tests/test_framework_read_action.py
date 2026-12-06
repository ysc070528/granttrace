"""drf-spectacular's ``<path words>_list`` / ``_retrieve`` operationIds are read evidence (3.0).

Django REST framework's read actions put the verb at the end. GrantTrace accepts the suffix only on
a GET or HEAD whose every other word is a word of the operation's own path; every write signal
still vetoes it, and no other suffix is read evidence.
"""

from __future__ import annotations

import unittest

from granttrace.scan_safety import read_decision, read_evidence

FRAMEWORK = "operation_id_framework_read_action"


def decide(method: str, path: str, operation_id: str, summary: str = ""):
    endpoint = {"method": method, "path": path, "operation_id": operation_id}
    if summary:
        endpoint["summary"] = summary
    return read_decision(endpoint)


class FrameworkReadActionTests(unittest.TestCase):
    def test_list_and_retrieve_of_the_path_are_reads(self):
        for method, path, operation_id in (
            ("GET", "/api/orders/", "orders_list"),
            ("GET", "/api/orders/{id}/", "orders_retrieve"),
            ("HEAD", "/api/orders/{id}/", "orders_retrieve"),
            ("GET", "/api/dcim/console-ports/", "dcim_console_ports_list"),
            ("GET", "/api/dcim/console-ports/{id}/trace/", "dcim_console_ports_trace_retrieve"),
            ("GET", "/api/authentication-check/", "authentication_check_retrieve"),
            ("GET", "/api/v2/teams/{team_id}/members/", "v2_teams_members_list"),
        ):
            with self.subTest(operation_id=operation_id, path=path):
                decision = decide(method, path, operation_id)
                self.assertEqual(decision["risk_class"], "READ")
                self.assertTrue(decision["allowed"])
                self.assertEqual(decision["evidence"], FRAMEWORK)
                self.assertEqual(decision["authorization_source"], "policy:read_evidence")

    def test_write_signals_still_veto(self):
        for path, operation_id in (
            ("/api/orders/{id}/cancel/", "orders_cancel_retrieve"),
            ("/api/payments/{id}/refund/", "payments_refund_retrieve"),
            ("/api/logout/", "logout_retrieve"),
            ("/api/reports/{id}/run/", "reports_run_retrieve"),
            ("/api/sync/{id}/", "sync_retrieve"),
        ):
            with self.subTest(operation_id=operation_id):
                decision = decide("GET", path, operation_id)
                self.assertEqual(decision["risk_class"], "WRITE")
                self.assertFalse(decision["allowed"])

    def test_a_summary_that_names_a_write_vetoes(self):
        self.assertEqual(read_evidence({"method": "GET", "path": "/api/orders/", "operation_id": "orders_list",
                                        "summary": "Delete all orders"}), (False, "summary_write_signal"))

    def test_words_must_come_from_the_path(self):
        for path, operation_id in (
            ("/api/orders/", "orders_items_list"),           # "items" is not in the path
            ("/api/users/{id}/", "users_delete_retrieve"),   # "delete" is not in the path
            ("/api/users/{id}/", "id_retrieve"),             # parameter names are not path words
            ("/", "root_list"),
        ):
            with self.subTest(operation_id=operation_id):
                self.assertNotEqual(decide("GET", path, operation_id)["risk_class"], "READ")

    def test_only_the_exact_lowercase_suffixes_on_get_or_head(self):
        for method, operation_id in (
            ("POST", "orders_list"),
            ("GET", "OrdersList"),
            ("GET", "orders_List"),
            ("GET", "orders_listing"),
            ("GET", "orders_retrieve_by_id"),
            ("GET", "orders__list"),
            ("GET", "_list"),
            ("GET", "orders_create"),
        ):
            with self.subTest(method=method, operation_id=operation_id):
                decision = decide(method, "/api/orders/", operation_id)
                self.assertNotEqual(decision.get("evidence"), FRAMEWORK)
                self.assertFalse(decision["risk_class"] == "READ" and method == "POST")


if __name__ == "__main__":
    unittest.main()
