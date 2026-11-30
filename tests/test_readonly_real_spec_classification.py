"""Table-driven regression tests for real-world OpenAPI operationId and summary patterns.

Uses (method, path, operation_id, summary) 4-tuples only; no third-party specifications are bundled.
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

import core.scan_safety as scan_safety
from core.config_scaffold import build_config_scaffold
from core.config_validator import ConfigValidator
from tests import readonly_round4_support as support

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

    def test_vampi_prepare_config_authorizes_unknown_case_study_reads(self) -> None:
        folder = Path(tempfile.mkdtemp(prefix="gt-vampi-prep-"))
        spec_path = support.write_spec(folder, [
            ("GET", "/createdb", "api_views.main.populate_db", "Creates and populates the database with dummy data"),
            ("GET", "/", "api_views.main.basic", "VAmPI home"),
            ("GET", "/users/v1", "api_views.users.get_all_users", "Retrieves all users"),
            ("GET", "/users/v1/_debug", "api_views.users.debug", "Retrieves all details for all users"),
            ("GET", "/me", "api_views.users.me", "Retrieves currently logged in user"),
            ("GET", "/users/v1/{username}", "api_views.users.get_by_username", "Retrieves user by username"),
            ("GET", "/books/v1", "api_views.books.get_all_books", "Retrieves all books"),
            ("GET", "/books/v1/{book_title}", "api_views.books.get_by_title", "Retrieves book by title"),
        ])
        draft, _ = build_config_scaffold(str(spec_path))
        draft_path = folder / "draft.json"
        draft_path.write_text(json.dumps(draft), encoding="utf-8")

        script_path = Path(__file__).resolve().parents[1] / "examples" / "vampi" / "prepare_config.py"
        mod_spec = importlib.util.spec_from_file_location("vampi_prepare_config", script_path)
        assert mod_spec is not None and mod_spec.loader is not None
        module = importlib.util.module_from_spec(mod_spec)
        mod_spec.loader.exec_module(module)

        registered: List[str] = []

        def fake_call(_base: str, method: str, path: str, body: Any = None, token: Any = None) -> Dict[str, Any]:
            if method == "POST" and path == "/users/v1/register":
                registered.append(body["username"])
                return {"status": "success"}
            if method == "POST" and path == "/users/v1/login":
                return {"auth_token": "tok-" + body["username"]}
            if method == "POST" and path == "/books/v1":
                return {"status": "success"}
            if method == "GET" and path == "/users/v1":
                return {"users": [{"username": name} for name in registered]}
            raise AssertionError(f"Unexpected call: {method} {path}")

        std_out = folder / "vampi.local.json"
        dbg_out = folder / "debug.local.json"
        raw_spec = json.loads(spec_path.read_text(encoding="utf-8"))
        with patch.object(module, "call", side_effect=fake_call):
            module.main("http://127.0.0.1:5002", str(draft_path), str(std_out), debug_field_rule=False)
            module.main("http://127.0.0.1:5002", str(draft_path), str(dbg_out), debug_field_rule=True)

        for out_file in (std_out, dbg_out):
            cfg = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(["GET /me", "GET /users/v1/_debug"], cfg.get("read_authorizations"))
            res = ConfigValidator.validate(cfg, raw_spec, spec_path=str(spec_path))
            self.assertEqual([], res.issues)


if __name__ == "__main__":
    unittest.main()
