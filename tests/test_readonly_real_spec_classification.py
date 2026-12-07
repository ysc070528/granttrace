"""Table-driven regression tests for real-world OpenAPI operationId and summary patterns.

Uses (method, path, operation_id, summary) 4-tuples only; no third-party specifications are bundled.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import patch

import granttrace.scan_safety as scan_safety
from granttrace.config_scaffold import build_config_scaffold
from granttrace.config_validator import ConfigValidator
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

REGRESSION1_DOUBLE_UNDERSCORE_WRITE_CASES: List[CaseTuple] = [
    ("GET", "/users/{id}", "users__add_user", None),
    ("GET", "/users/{id}", "users__lock_user", None),
    ("GET", "/users/{id}", "users__deploy_user", None),
    ("GET", "/users/{id}", "users__register_user", None),
    ("GET", "/users/{id}", "users__invite_user", None),
    ("GET", "/users/{id}", "users__grant_user", None),
]

REGRESSION2_AZURE_AND_FASTAPI_READ_CASES: List[CaseTuple] = [
    ("GET", "/subscriptions/{subId}/virtualMachines/{vmName}", "VirtualMachines_Get", None),
    ("GET", "/users/{id}", "Users_Get", None),
    ("GET", "/subscriptions/{subId}/resourceGroups/{rg}/virtualMachines", "VirtualMachines_ListByResourceGroup", None),
    ("GET", "/items/{item_id}", "read_item_items__item_id__get", None),
]

REGRESSION2_FASTAPI_UNKNOWN_CASES: List[CaseTuple] = [
    ("GET", "/users/{user_id}", "nudge_user_users__user_id__get", None),
]

_DB1561E_REV = "db1561eb6ccf35a9877aee35b4203f7372e45ab2"
_DB1561E_NS_SEP = re.compile(r"::|__|[.#]")


def _cap(word: str) -> str:
    return word[:1].upper() + word[1:]


def _write_naming_styles(verb: str) -> Dict[str, Tuple[str, str]]:
    return {
        "camelCase": ("/users/{id}", f"{verb}User"),
        "snake_case": ("/users/{id}", f"{verb}_user"),
        "Pascal_Ns": ("/users/{id}", f"Users_{_cap(verb)}User"),
        "Ctrl_ns": ("/users/{id}", f"UsersController_{verb}User"),
        "Dot.ns": ("/users/{id}", f"users.{verb}_user"),
        "slash/ns": ("/users/{id}", f"users/{verb}_user"),
        "lower__ns": ("/users/{id}", f"users__{verb}_user"),
        "Pascal__ns": ("/users/{id}", f"Users__{verb}_user"),
        "FastAPI_with_param": ("/users/{user_id}", f"{verb}_user_users__user_id__get"),
        "FastAPI_no_param": ("/users", f"{verb}_user_users_get"),
        "_get_suffix": ("/users/{id}", f"{verb}_get"),
    }


def _build_db1561e_reference_decision() -> Tuple[Callable[..., Dict[str, Any]], Optional[Callable[..., Dict[str, Any]]]]:
    """Build db1561e's read_decision (plus git-loaded db1561e module when full git history is present)."""
    def ns_parts(raw: Any) -> List[str]:
        if not isinstance(raw, str):
            return []
        parts = _DB1561E_NS_SEP.split(raw)
        if any(char.isupper() for char in raw):
            parts = [piece for part in parts for piece in part.split("_")]
        parts = [part for part in parts if re.search(r"[A-Za-z]", part)]
        return parts if len(parts) > 1 else []

    def op_method_part(operation_id: Any) -> str:
        if not isinstance(operation_id, str) or not operation_id.strip():
            return ""
        if scan_safety._SYNTHESIZED_OPERATION_ID.match(operation_id):
            return ""
        last = [piece for piece in scan_safety._OPERATION_PATH_SEPARATOR.split(operation_id) if piece.strip()]
        if not last:
            return ""
        method = last[-1]
        parts = ns_parts(method)
        return parts[-1] if parts else method

    def rd_evidence(endpoint: Dict[str, Any]) -> Tuple[bool, str]:
        method_part = op_method_part(endpoint.get("operation_id"))
        if not method_part:
            raw = endpoint.get("operation_id")
            synthesized = isinstance(raw, str) and bool(scan_safety._SYNTHESIZED_OPERATION_ID.match(raw))
            return False, "synthesized_operation_id" if synthesized else "no_operation_id"
        reason = "operation_id_read"
        if not scan_safety._LEADING_CONSISTENT_READ.search(scan_safety._words(method_part)):
            # drf-spectacular: <words of the path>_list / _retrieve on a GET or HEAD.
            raw = endpoint.get("operation_id")
            words, _, action = raw.rpartition("_") if isinstance(raw, str) else ("", "", "")
            path_words = set(re.split(r"[^a-z0-9]+", re.sub(r"\{[^{}/]+\}", "/", endpoint.get("path", "").lower())))
            path_words.discard("")
            if not (endpoint.get("method") in ("GET", "HEAD") and action in ("list", "retrieve")
                    and re.fullmatch(r"[a-z0-9]+(?:_[a-z0-9]+)*", words or "-")
                    and path_words and set(words.split("_")) <= path_words):
                return False, "operation_id_not_read"
            reason = "operation_id_framework_read_action"
        summary = endpoint.get("summary")
        if isinstance(summary, str) and summary.strip():
            visible = scan_safety._visible(summary).strip()
            if visible[:1].isascii() and visible[:1].isalpha():
                if not scan_safety._LEADING_CONSISTENT_READ.search(scan_safety._words(visible)):
                    return False, "summary_not_read"
                return True, "operation_id_and_summary_read"
            return True, "summary_not_assessed"
        return True, reason

    def homograph_evidence(endpoint: Dict[str, Any]) -> bool:
        method_part = op_method_part(endpoint.get("operation_id"))
        id_words = scan_safety._words(method_part).split()
        reading, word = scan_safety._homograph_reading(id_words)
        if reading != "read" or id_words[0] != word:
            return False
        if scan_safety._signal_of(endpoint, False, lambda _ep, candidate, homograph: homograph and candidate == word):
            return False
        summary = endpoint.get("summary")
        if isinstance(summary, str) and summary.strip():
            visible = scan_safety._visible(summary).strip()
            if visible[:1].isascii() and visible[:1].isalpha():
                first_clause = scan_safety._words(re.split(r"[.!?;\n]+", visible, maxsplit=1)[0]).split()
                return bool(
                    scan_safety._LEADING_CONSISTENT_READ.search(scan_safety._words(visible))
                    or (scan_safety._homograph_clause(first_clause) == ("read", word) and first_clause[0] == word)
                )
        return True

    def patched_decision(endpoint: Dict[str, Any], *, blanket: bool = False) -> Dict[str, Any]:
        with patch.multiple(
            scan_safety,
            _namespace_parts=ns_parts,
            operation_method_part=op_method_part,
            read_evidence=rd_evidence,
            _homograph_read_evidence=homograph_evidence,
        ):
            return scan_safety.read_decision(endpoint, blanket=blanket)

    repo_root = Path(__file__).resolve().parents[1]
    git_decision: Optional[Callable[..., Dict[str, Any]]] = None
    try:
        src = subprocess.check_output(
            ["git", "-C", str(repo_root), "show", f"{_DB1561E_REV}:granttrace/scan_safety.py"],
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
        )
    except (OSError, subprocess.CalledProcessError):
        src = ""
    if src:
        folder = Path(tempfile.mkdtemp(prefix="gt-db1561e-"))
        mod_file = folder / "scan_safety_db1561e.py"
        mod_file.write_text(src, encoding="utf-8")
        spec = importlib.util.spec_from_file_location("scan_safety_db1561e", mod_file)
        assert spec is not None and spec.loader is not None
        db_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(db_mod)
        git_decision = db_mod.read_decision
    return patched_decision, git_decision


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

    def test_regression1_double_underscore_writes_stay_write_even_under_blanket(self) -> None:
        for case in REGRESSION1_DOUBLE_UNDERSCORE_WRITE_CASES:
            ep = _endpoint(case)
            with self.subTest(blanket=False, case=case):
                default_dec = scan_safety.read_decision(ep, blanket=False)
                self.assertEqual(("WRITE", False), (default_dec["risk_class"], default_dec["allowed"]))
            with self.subTest(blanket=True, case=case):
                blanket_dec = scan_safety.read_decision(ep, blanket=True)
                self.assertEqual(("WRITE", False), (blanket_dec["risk_class"], blanket_dec["allowed"]))

    def test_write_verb_matrix_has_zero_downgrades_against_db1561e(self) -> None:
        patched_db1561e, git_db1561e = _build_db1561e_reference_decision()
        verbs = sorted(set(scan_safety._ACTIONS) | set(scan_safety._SIDE_EFFECT_ACTIONS))
        # The reconstruction uses the current vocabulary, so it can reproduce the git module only for the
        # verbs db1561e already had; a word added later (charge, payout) has no db1561e decision to match.
        # Every verb is still checked for downgrades against the reconstruction below.
        git_verbs: set = set()
        if git_db1561e is not None:
            git_globals = git_db1561e.__globals__
            git_verbs = set(git_globals["_ACTIONS"]) | set(git_globals["_SIDE_EFFECT_ACTIONS"])
        downgrades_by_mode: Dict[bool, List[Tuple[str, str, str, str, str]]] = {False: [], True: []}
        refuse_to_allow_by_mode: Dict[bool, List[Tuple[str, str, str, str, str]]] = {False: [], True: []}
        for verb in verbs:
            for style, (path, op_id) in _write_naming_styles(verb).items():
                ep = {"method": "GET", "path": path, "operation_id": op_id, "summary": "", "description": ""}
                for blanket in (False, True):
                    base_dec = patched_db1561e(ep, blanket=blanket)
                    if git_db1561e is not None and verb in git_verbs:
                        git_dec = git_db1561e(ep, blanket=blanket)
                        self.assertEqual(
                            (git_dec["risk_class"], bool(git_dec["allowed"])),
                            (base_dec["risk_class"], bool(base_dec["allowed"])),
                        )
                    cur_dec = scan_safety.read_decision(ep, blanket=blanket)
                    if base_dec["risk_class"] == "WRITE" and cur_dec["risk_class"] != "WRITE":
                        downgrades_by_mode[blanket].append(
                            (verb, style, op_id, base_dec["risk_class"], cur_dec["risk_class"])
                        )
                    if not base_dec["allowed"] and cur_dec["allowed"]:
                        refuse_to_allow_by_mode[blanket].append(
                            (verb, style, op_id, base_dec["risk_class"], cur_dec["risk_class"])
                        )
        self.assertEqual([], downgrades_by_mode[False])
        self.assertEqual([], downgrades_by_mode[True])
        self.assertEqual([], refuse_to_allow_by_mode[False])
        self.assertEqual([], refuse_to_allow_by_mode[True])

    def test_regression2_azure_pascal_get_kept_while_lowercase_fastapi_suffix_stripped(self) -> None:
        for case in REGRESSION2_AZURE_AND_FASTAPI_READ_CASES:
            with self.subTest(expected="READ", case=case):
                decision = scan_safety.read_decision(_endpoint(case))
                self.assertEqual(
                    ("READ", True, "policy:read_evidence"),
                    (decision["risk_class"], decision["allowed"], decision["authorization_source"]),
                )
        for case in REGRESSION2_FASTAPI_UNKNOWN_CASES:
            with self.subTest(expected="UNKNOWN", case=case):
                decision = scan_safety.read_decision(_endpoint(case))
                self.assertEqual(("UNKNOWN", False), (decision["risk_class"], decision["allowed"]))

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
