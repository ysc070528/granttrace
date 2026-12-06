"""Edge and fail-closed branches of round three's rules: each refuses, or reads, as documented.

Covers a non-ASCII query string that NFKC leaves unchanged, a path character that NFKC expands into a
separator look-alike (½ becomes 1⁄2), the homograph clause forms without a listed object, the POST
short-identifier rule next to the new path findings, read_clearance() for an operation that clears
nothing, target_path_warnings() for a URL it cannot read, and the console warning for an action target
under --validate-config.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from granttrace import cli as api_sentinel
import granttrace.scan_safety as scan_safety
from granttrace.scan_safety import read_clearance, read_only_risk, read_path_risk, target_path_warnings


def get(path: str = "/api/items/{id}", summary: str = "", operation_id: str = "getItem", method: str = "GET"):
    return {"method": method, "path": path, "operation_id": operation_id, "summary": summary, "description": ""}


class UnicodeEdgeTests(unittest.TestCase):
    def test_a_query_that_normalization_leaves_alone_is_read(self) -> None:
        self.assertIsNone(read_path_risk("http://127.0.0.1:9/api/search?q=汉字"))

    def test_a_character_that_normalizes_to_a_separator_look_alike_is_ambiguous(self) -> None:
        risk = read_path_risk("http://127.0.0.1:9/api/x/½")
        self.assertIsNotNone(risk)
        assert risk is not None
        self.assertEqual(risk["safety_signal"], "path_ambiguity")


class HomographClauseEdgeTests(unittest.TestCase):
    def test_clause_forms_without_a_listed_object(self) -> None:
        # A determiner makes the clause the operation's own action, whatever the object.
        self.assertIsNotNone(read_only_risk(get(summary="Close the drawer")))
        self.assertIsNotNone(read_only_risk(get(summary="Close everything now")))
        # Without a determiner only a listed object does; "post" with a bare plural is a noun phrase.
        self.assertIsNotNone(read_only_risk(get(summary="Close ticket")))
        self.assertIsNone(read_only_risk(get(summary="Post comments")))
        self.assertEqual(scan_safety._homograph_clause(["post", "comments"]), ("", "post"))
        self.assertEqual(scan_safety._homograph_clause(["close", "the", "drawer"]), ("action", "close"))


class PostIdentifierEdgeTests(unittest.TestCase):
    def test_a_post_path_piece_with_a_short_write_identifier_is_refused(self) -> None:
        risk = read_only_risk(get("/api/del-user/search", operation_id="searchUsers", method="POST"))
        self.assertIsNotNone(risk)
        assert risk is not None
        self.assertEqual(risk["safety_signal"], "path")


class ClearanceEdgeTests(unittest.TestCase):
    def test_operations_that_clear_nothing(self) -> None:
        self.assertIsNone(read_clearance({"method": "GE T", "path": "/gists/{id}/star"}))
        self.assertIsNone(read_clearance(get("/gists/{id}/star", "Check if a gist is starred", method="POST")))
        self.assertIsNone(read_clearance(get("/gists/{id}/star", "")))  # refused: nothing to clear
        self.assertIsNone(read_clearance(get("/api/orders/{id}")))  # no homograph literal
        self.assertEqual(read_clearance(get("/gists/{id}/star", "Check if a gist is starred")), "/gists/{id}/star")


class TargetWarningEdgeTests(unittest.TestCase):
    def test_a_target_the_warnings_cannot_read_gives_none(self) -> None:
        self.assertEqual(target_path_warnings("http://[::1/admin/impersonate/api"), [])
        self.assertEqual(target_path_warnings("http://127.0.0.1:9/%FF/api"), [])

    def test_validation_warns_about_an_action_target(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        spec = {"openapi": "3.0.3", "info": {"title": "edges", "version": "1"},
                "paths": {"/api/orders/{id}": {"get": {"operationId": "getOrder", "responses": {
                    "200": {"description": "ok"}}, "parameters": [{"name": "id", "in": "path", "required": True,
                                                                  "schema": {"type": "string"}}]}}}}
        spec_path = Path(folder.name) / "openapi.json"
        spec_path.write_text(json.dumps(spec), encoding="utf-8")
        config_path = Path(folder.name) / "config.json"
        config_path.write_text(json.dumps({}), encoding="utf-8")
        # Round four (RC-2, RC-3): an authorized action target is never silent; the console names the
        # operator authorization instead of the refusal.
        for flags, refused in (([], True), (["--allow-action-target-path"], False),
                               (["--allow-action-target-path", "/admin/impersonate"], False)):
            with self.subTest(flags=flags):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    api_sentinel.main(["--spec", str(spec_path), "--config", str(config_path), "--validate-config",
                                       "--target", "http://127.0.0.1:9/admin/impersonate", *flags])
                self.assertIn("safety_signal=target_path)", err.getvalue())
                self.assertEqual("the scan refuses this target" in err.getvalue(), refused, err.getvalue())
                self.assertEqual("authorized by the operator" in err.getvalue(), not refused, err.getvalue())


if __name__ == "__main__":
    unittest.main()
