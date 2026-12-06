"""The console and the --init-config checklist say how to send UNKNOWN reads, and when nothing is read.

Specifications whose operationIds name no read action (``users_index``, ``userDetails``) have no
read evidence, so every GET is UNKNOWN and a scan tests none of them. The guidance names both ways
to authorize them; it never changes a decision. drf-spectacular's ``<path words>_list`` and
``_retrieve`` are read evidence since 3.0 (DRF_NAMES below).
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Tuple

from granttrace.config_scaffold import build_config_scaffold
from tests import readonly_round4_support as support

_NO_READS = "documented GET/HEAD operation(s) is allowed, so this scan tests none of them"
_UNKNOWN_REFUSED = "have no consistent read evidence (UNKNOWN) and are refused"
_HOW_TO_SEND = "--authorize-unverified-reads to release every UNKNOWN GET/HEAD"


def _get(operation_id: str, description: str = "") -> Dict[str, object]:
    operation: Dict[str, object] = {"operationId": operation_id, "responses": {"200": {"description": "OK"}}}
    if description:
        operation["description"] = description
    return operation


def _spec(paths: Dict[str, Dict[str, object]]) -> Path:
    folder = Path(tempfile.mkdtemp(prefix="gt-unknown-guidance-"))
    spec = folder / "openapi.json"
    for path, item in paths.items():
        if "{id}" in path:
            item["parameters"] = [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}]
    spec.write_text(json.dumps({"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": paths}),
                    encoding="utf-8")
    return spec


# operationIds that name the resource but no read action, with generated descriptions, and one GET
# whose path names an action: every read is UNKNOWN or WRITE.
DRF = {
    "/api/users/": {"get": _get("users_index", "Get a list of user objects.")},
    "/api/users/{id}/": {"get": _get("user_details", "Get a user object.")},
    "/api/payments/{id}/refund/": {"get": _get("payments_refund_retrieve")},
}
# drf-spectacular's default naming: read evidence since 3.0; the refund GET stays a WRITE.
DRF_NAMES = {
    "/api/users/": {"get": _get("users_list", "Get a list of user objects.")},
    "/api/users/{id}/": {"get": _get("users_retrieve", "Get a user object.")},
    "/api/payments/{id}/refund/": {"get": _get("payments_refund_retrieve")},
}
MIXED = {
    "/api/users/{id}/": {"get": _get("getUser")},
    "/api/teams/{id}/": {"get": _get("team_details")},
}
ALL_READ = {
    "/api/users/{id}/": {"get": _get("getUser")},
    "/api/teams/": {"get": _get("listTeams")},
}
ONLY_WRITE = {
    "/api/payments/{id}/refund/": {"get": _get("payments_refund_retrieve")},
}
# No operationId at all: just as UNKNOWN, and the warning names this cause too.
NO_OPERATION_IDS: Dict[str, Dict[str, object]] = {
    "/api/users/{id}/": {"get": {"summary": "Get a user", "responses": {"200": {"description": "OK"}}}},
}


def _dry_run(paths: Dict[str, Dict[str, object]], *extra: str) -> Tuple[int, str]:
    code, _, err = support.run_cli(["--spec", str(_spec(paths)), "--target", "http://127.0.0.1:9",
                                    "--dry-run", *extra])
    return code, err


class ConsoleGuidanceTests(unittest.TestCase):
    def test_generated_operation_ids_warn_that_no_read_is_tested(self) -> None:
        code, err = _dry_run(DRF)
        self.assertEqual(0, code, err)
        self.assertIn("[INFO] 2 read operation(s) " + _UNKNOWN_REFUSED, err)
        self.assertIn("[WARN] None of the 3 " + _NO_READS, err)
        self.assertIn("does not start with a read verb", err)
        self.assertIn("read_authorizations", err)
        self.assertIn(_HOW_TO_SEND, err)
        self.assertIn("neither releases an operation with a write signal", err)

    def test_missing_operation_ids_get_the_same_warning(self) -> None:
        _, err = _dry_run(NO_OPERATION_IDS)
        self.assertIn("[WARN] None of the 1 " + _NO_READS, err)
        self.assertIn("Operations without an operationId", err)
        self.assertIn(_HOW_TO_SEND, err)

    def test_some_reads_allowed_gives_guidance_without_the_warning(self) -> None:
        _, err = _dry_run(MIXED)
        self.assertIn("[INFO] 1 read operation(s) " + _UNKNOWN_REFUSED, err)
        self.assertIn(_HOW_TO_SEND, err)
        self.assertNotIn(_NO_READS, err)

    def test_blanket_authorization_leaves_nothing_to_explain(self) -> None:
        _, err = _dry_run(DRF, "--authorize-unverified-reads")
        self.assertNotIn(_UNKNOWN_REFUSED, err)
        self.assertNotIn(_NO_READS, err)
        # Every release is still itemized; the write stays refused and is not listed.
        self.assertIn("Read authorized without read evidence: GET /api/users/", err)
        self.assertNotIn("Read authorized without read evidence: GET /api/payments/{id}/refund/", err)

    def test_drf_spectacular_names_are_read_and_the_action_path_stays_refused(self) -> None:
        code, err = _dry_run(DRF_NAMES)
        self.assertEqual(0, code, err)
        self.assertNotIn(_UNKNOWN_REFUSED, err)
        self.assertNotIn(_NO_READS, err)
        review = ChecklistGuidanceTests().review(DRF_NAMES)
        self.assertEqual([], review["pending"])
        self.assertEqual(["GET /api/payments/{id}/refund/"], [item["operation"] for item in review["not_releasable"]])

    def test_no_unknown_read_prints_nothing(self) -> None:
        for paths in (ALL_READ, ONLY_WRITE, DRF_NAMES):
            with self.subTest(paths=sorted(paths)):
                _, err = _dry_run(paths)
                self.assertNotIn(_UNKNOWN_REFUSED, err)
                self.assertNotIn(_NO_READS, err)
                self.assertNotIn(_HOW_TO_SEND, err)


class ChecklistGuidanceTests(unittest.TestCase):
    def review(self, paths: Dict[str, Dict[str, object]]) -> Dict[str, object]:
        _, checklist = build_config_scaffold(str(_spec(paths)))
        return checklist["read_authorization_review"]

    def test_no_read_evidence_note_when_every_read_is_refused(self) -> None:
        review = self.review(DRF)
        note = review.get("no_read_evidence")
        self.assertIsInstance(note, str)
        self.assertIn("does not start with a read verb", note)
        self.assertIn("--authorize-unverified-reads", note)
        self.assertIn("not_releasable", note)
        self.assertEqual(["GET /api/payments/{id}/refund/"], [item["operation"] for item in review["not_releasable"]])
        self.assertIn("without an operationId", self.review(NO_OPERATION_IDS).get("no_read_evidence", ""))

    def test_no_note_when_a_read_is_allowed_or_nothing_is_unknown(self) -> None:
        for paths in (MIXED, ALL_READ, ONLY_WRITE):
            with self.subTest(paths=sorted(paths)):
                self.assertNotIn("no_read_evidence", self.review(paths))


if __name__ == "__main__":
    unittest.main()
