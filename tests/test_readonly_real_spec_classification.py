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


if __name__ == "__main__":
    unittest.main()
