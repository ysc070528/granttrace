"""Table-driven regression tests for real-world OpenAPI operationId and summary patterns.

Uses (method, path, operation_id, summary) 4-tuples only; no third-party specifications are bundled.
"""

from __future__ import annotations

import unittest
from typing import List, Optional, Tuple

import core.scan_safety as scan_safety

CaseTuple = Tuple[str, str, Optional[str], Optional[str]]

# Problem 1: snake_case operationIds containing uppercase suffixes/words keep their leading verb,
# while PascalCase/Controller_Method namespaces still resolve to their method part.
PROBLEM1_READ_CASES: List[CaseTuple] = [
    ("GET", "/workshop/api/shop/orders/{order_id}", "get_order_byID", "Get Order Based on ID"),
    ("GET", "/workshop/api/mechanic/mechanic_report", "get_report_byID", "Get Service Report"),
    ("GET", "/orders/{order_id}", "get_order_byID", None),
    ("GET", "/orders/{order_id}", "fetch_Order", None),
    ("GET", "/users", "list_Users", None),
    ("GET", "/orders/{id}", "Orders_GetById", None),
    ("GET", "/repos/{owner}/{repo}", "repos/get", None),
    ("GET", "/invoices/{id}", "BillingService.getInvoice", None),
    ("GET", "/users/{id}", "UsersController_findOne", None),
]

PROBLEM1_WRITE_CASES: List[CaseTuple] = [
    ("GET", "/sessions/current", "AuthController_logOut", None),
    ("GET", "/invoices/{id}", "BillingService.refundPayment", None),
    ("GET", "/users/{id}/delete", "getUser", "Get user"),
    ("GET", "/payments/{id}/refund", "getPayment", "Get payment"),
]

# Problem 2: trailing HTTP method suffixes (such as FastAPI's ...__get) are never read evidence;
# the verb at the start of operationId decides.
PROBLEM2_READ_CASES: List[CaseTuple] = [
    ("GET", "/items/{item_id}", "read_item_items__item_id__get", "Read Item"),
    ("GET", "/items/{item_id}", "read_item_items__item_id__get", None),
]

PROBLEM2_UNKNOWN_CASES: List[CaseTuple] = [
    ("GET", "/users/{user_id}", "nudge_user_users__user_id__get", None),
    ("GET", "/users/{user_id}", "nudge_user_users__user_id__get", "Nudge User"),
    ("GET", "/ping", "ping", None),
    ("GET", "/me", "me", None),
    ("GET", "/health", "healthCheck", None),
]

# Problem 3: summary only vetoes when it matches an existing write/side-effect rule; noun phrases or
# leading return/returns/download summaries do not contradict a read operationId.
PROBLEM3_READ_CASES: List[CaseTuple] = [
    ("GET", "/users/{id}", "getUser", "Returns a user"),
    ("GET", "/users/{id}", "getUser", "User details"),
    ("GET", "/health", "getHealth", "Health check"),
    ("GET", "/store/inventory", "getInventory", "Returns pet inventories by status"),
    ("GET", "/reports/{id}", "getReport", "Return report summary"),
    ("GET", "/reports/{id}", "getReport", "Download report PDF"),
]

PROBLEM3_UNKNOWN_CASES: List[CaseTuple] = [
    ("GET", "/users/{user_id}", "nudge_user_users__user_id__get", "Nudge User"),
    ("GET", "/ping", "ping", "Health check"),
    ("GET", "/me", "me", "Returns current user"),
    ("GET", "/health", "healthCheck", "Returns health status"),
    ("GET", "/orders/{id}", "returnOrder", "Returns an order"),
    ("GET", "/reports/{id}", "downloadReport", "Download report"),
]

PROBLEM3_SUMMARY_VETO_WRITE_CASES: List[CaseTuple] = [
    ("GET", "/users/{id}", "getUser", "Delete the user"),
    ("GET", "/carts/{id}", "getCart", "Returns the cart, or creates one if none exists"),
    ("GET", "/sessions/current", "getSession", "Session logout"),
    ("GET", "/accounts/{id}/close", "getAccountClose", "Close the account"),
]


def _endpoint(case: CaseTuple) -> dict[str, str]:
    method, path, op_id, summary = case
    return {
        "method": method,
        "path": path,
        "operation_id": "" if op_id is None else op_id,
        "summary": "" if summary is None else summary,
        "description": "",
    }


class RealSpecOperationClassificationTests(unittest.TestCase):
    def test_problem1_snake_case_with_uppercase_and_controller_namespaces(self) -> None:
        for case in PROBLEM1_READ_CASES:
            with self.subTest(expected="READ", case=case):
                decision = scan_safety.read_decision(_endpoint(case))
                self.assertEqual(
                    ("READ", True, "policy:read_evidence"),
                    (decision["risk_class"], decision["allowed"], decision["authorization_source"]),
                )
        for case in PROBLEM1_WRITE_CASES:
            with self.subTest(expected="WRITE", case=case):
                decision = scan_safety.read_decision(_endpoint(case))
                self.assertEqual(("WRITE", False), (decision["risk_class"], decision["allowed"]))

    def test_problem2_fastapi_method_suffix_never_counts_as_read_evidence(self) -> None:
        for case in PROBLEM2_READ_CASES:
            with self.subTest(expected="READ", case=case):
                decision = scan_safety.read_decision(_endpoint(case))
                self.assertEqual(
                    ("READ", True, "policy:read_evidence"),
                    (decision["risk_class"], decision["allowed"], decision["authorization_source"]),
                )
        for case in PROBLEM2_UNKNOWN_CASES:
            with self.subTest(expected="UNKNOWN", case=case):
                decision = scan_safety.read_decision(_endpoint(case))
                self.assertEqual(("UNKNOWN", False), (decision["risk_class"], decision["allowed"]))

    def test_problem3_summary_only_vetoes_when_it_names_a_write_or_side_effect(self) -> None:
        for case in PROBLEM3_READ_CASES:
            with self.subTest(expected="READ", case=case):
                decision = scan_safety.read_decision(_endpoint(case))
                self.assertEqual(
                    ("READ", True, "policy:read_evidence"),
                    (decision["risk_class"], decision["allowed"], decision["authorization_source"]),
                )
        for case in PROBLEM3_UNKNOWN_CASES:
            with self.subTest(expected="UNKNOWN", case=case):
                decision = scan_safety.read_decision(_endpoint(case))
                self.assertEqual(("UNKNOWN", False), (decision["risk_class"], decision["allowed"]))
        for case in PROBLEM3_SUMMARY_VETO_WRITE_CASES:
            with self.subTest(expected="WRITE", case=case):
                decision = scan_safety.read_decision(_endpoint(case))
                self.assertEqual(("WRITE", False), (decision["risk_class"], decision["allowed"]))


if __name__ == "__main__":
    unittest.main()
