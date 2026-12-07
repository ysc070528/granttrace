"""The method part of an operationId after a lowercase "__" namespace or a FastAPI "{tag}-" prefix.

FastAPI's documentation recommends ``generate_unique_id_function`` returning
f"{route.tags[0]}-{route.name}" for client generation (full-stack-fastapi-template uses it), so a
route function read_items tagged "items" is ``items-read_items``. Its method part is the function
name; before this rule the tag led the identifier and every such GET was UNKNOWN. A lowercase "__"
namespace (``users__get_user``) is read the same way. These rules only choose where the method
part starts: write signals anywhere in the identifier, path or summary still refuse.
"""

from __future__ import annotations

import unittest
from typing import List, Optional, Tuple

from granttrace.scan_safety import operation_method_part, read_decision

Case = Tuple[str, str, Optional[str]]  # path, operationId, summary

# The GET routes of full-stack-fastapi-template (backend/app/api/routes), as FastAPI names them:
# operationId "{tag}-{function name}", summary the function name in title case.
FASTAPI_TEMPLATE_READS: List[Case] = [
    ("/api/v1/items/", "items-read_items", "Read Items"),
    ("/api/v1/items/{id}", "items-read_item", "Read Item"),
    ("/api/v1/users/", "users-read_users", "Read Users"),
    ("/api/v1/users/me", "users-read_user_me", "Read User Me"),
    ("/api/v1/users/{user_id}", "users-read_user_by_id", "Read User By Id"),
    ("/api/v1/inventory/", "inventory-management-list_items", None),  # a tag with a hyphen
]
NAMESPACE_READS: List[Case] = [
    ("/users/{id}", "users__get_user", None),
    ("/users", "users__list_users", None),
    ("/users/{id}", "users__getUser", None),
]
# No read verb after the namespace: UNKNOWN, as before.
UNKNOWN: List[Case] = [
    ("/api/v1/utils/health-check/", "utils-health_check", "Health Check"),
    ("/api/v1/users/{id}/nudge", "users-nudge_user", "Nudge User"),
    ("/users/{id}", "users__nudge_user", None),
    ("/users/{user_id}", "nudge_user_users__user_id__get", None),  # FastAPI's default suffix
    ("/Users/{id}", "nudge_user_Users__id__get", None),
]
# A write anywhere still refuses, under every authorization.
WRITES: List[Case] = [
    ("/api/v1/items/{id}", "items-delete_item", "Delete Item"),
    ("/api/v1/items/{id}", "items-purge_cache", None),
    ("/api/v1/items/{id}", "items-refund_item", None),
    ("/users/{id}", "users__add_user", None),
    ("/users/{id}", "users__lock_user", None),
]
# Identifiers whose method part these rules leave as it was.
UNCHANGED_READS: List[Tuple[str, str]] = [
    ("read_item_items__item_id__get", "read_item_items__item_id"),
    ("read_user_Users__id__get", "read_user_Users__id__get"),
    ("Users__Get", "Get"),
    ("get-user", "get-user"),
    ("get-user_profile", "get-user_profile"),
    ("repos/list-for-org", "list-for-org"),
    ("VirtualMachines_Get", "Get"),
    ("get_order_byID", "get_order_byID"),
    ("UsersController_findOne", "findOne"),
]


def _decision(case: Case, **authorization: bool) -> dict:
    path, operation_id, summary = case
    return read_decision({"method": "GET", "path": path, "operation_id": operation_id, "summary": summary},
                         **authorization)


class OperationIdNamespaceTests(unittest.TestCase):
    def test_fastapi_tag_and_route_name_is_read_evidence(self) -> None:
        for case in FASTAPI_TEMPLATE_READS:
            with self.subTest(operation_id=case[1]):
                self.assertEqual(case[1].rpartition("-")[2], operation_method_part(case[1]))
                decision = _decision(case)
                self.assertEqual(("READ", True), (decision["risk_class"], decision["allowed"]))

    def test_lowercase_double_underscore_namespace_is_read_evidence(self) -> None:
        for case in NAMESPACE_READS:
            with self.subTest(operation_id=case[1]):
                self.assertEqual("READ", _decision(case)["risk_class"])

    def test_no_read_verb_after_the_namespace_stays_unknown(self) -> None:
        for case in UNKNOWN:
            with self.subTest(operation_id=case[1]):
                self.assertEqual(("UNKNOWN", False), (_decision(case)["risk_class"], _decision(case)["allowed"]))

    def test_writes_stay_refused_with_every_authorization(self) -> None:
        for case in WRITES:
            with self.subTest(operation_id=case[1]):
                for authorization in ({}, {"blanket": True}):
                    decision = _decision(case, **authorization)
                    self.assertEqual("WRITE", decision["risk_class"])
                    self.assertFalse(decision["allowed"])

    def test_other_identifiers_keep_their_method_part(self) -> None:
        for operation_id, method_part in UNCHANGED_READS:
            with self.subTest(operation_id=operation_id):
                self.assertEqual(method_part, operation_method_part(operation_id))
                self.assertEqual("READ", _decision(("/things/{id}", operation_id, None))["risk_class"])


if __name__ == "__main__":
    unittest.main()
