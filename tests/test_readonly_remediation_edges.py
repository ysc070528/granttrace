"""Edge and fail-closed branches of this round's read-only rules: each refuses, or reads, as documented.

Covers the GraphQL operation lexer (comments, strings, fragments, documents that are not executable),
the method part of a namespaced operationId that is a single-case compound, the writer's own case
changes in a split single-case word, target URLs that cannot be parsed, write bodies too large to
check, a POST path that cannot be decoded, and the plan's HEAD decision from filled values.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import granttrace.scan_safety as scan_safety
from granttrace.auditor import APISentinelAuditor
from granttrace.scan_safety import concrete_path_risk, read_only_body_risk, read_only_risk

OK = {"200": {"description": "ok"}}
IDENTITIES = {"owner": {"id": "1001", "token": "Bearer OWNER_TOK", "parameters": {"id": "1001"}},
              "visitor": {"id": "1002", "token": "Bearer VISITOR_TOK", "parameters": {"id": "1002"}},
              "anonymous": {}}


class GraphQLLexerTests(unittest.TestCase):
    def test_operations_are_read_past_comments_strings_and_fragments(self) -> None:
        operations = scan_safety._graphql_operations
        self.assertEqual(operations('# mutation in a comment\nquery GetRefund { refund(note: "a } {") { id } }'),
                         [("query", "GetRefund")])
        self.assertEqual(operations('query GetRefund { refund(note: """mutation { }""") { id } }'),
                         [("query", "GetRefund")])
        # An escaped quote does not end the string: esc" { stays inside it.
        self.assertEqual(operations('query GetRefund { refund(note: "esc\\" { ") { id } }'),
                         [("query", "GetRefund")])
        self.assertEqual(operations("query GetRefund { ...F } fragment F on Refund { id }"),
                         [("query", "GetRefund")])
        self.assertEqual(operations("{ refund { id } }"), [("query", "")])
        self.assertEqual(operations("query { refund { id } }"), [("query", "")])
        self.assertIsNone(operations("\u00e9t\u00e9 { refund { id } }"))  # not a GraphQL name
        self.assertEqual(operations("subscription OnRefund { refund { id } }"), [("subscription", "OnRefund")])

    def test_documents_that_are_not_executable_are_not_read(self) -> None:
        operations = scan_safety._graphql_operations
        for text in ("type Query { refund: Refund }", "query GetRefund", "fragment F on Refund",
                     "query GetRefund { refund { id }", "query GetRefund { refund } }", "fragment F on R { id }",
                     "query GetRefund { refund { id } } 7"):
            with self.subTest(text=text):
                self.assertIsNone(operations(text))
        # Such a document is no proof that the operation name is a label.
        for text in ("type Query { refund: Refund }", "fragment F on Refund { id }"):
            with self.subTest(document=text):
                self.assertIsNotNone(read_only_body_risk({"operationName": "GetRefund", "query": text}))
        self.assertIsNone(read_only_body_risk({"operationName": "OnRefund",
                                               "query": "subscription OnRefund { refund { id } }"}))


class IdentifierEdgeTests(unittest.TestCase):
    def test_a_namespaced_single_case_compound_is_refused(self) -> None:
        risk = read_only_risk({"method": "GET", "path": "/carts/{id}", "operation_id": "Orders.getorcreate"})
        self.assertIsNotNone(risk)
        assert risk is not None
        self.assertEqual(risk["safety_signal"], "operation_id")
        self.assertIn("conditional or follow-up write", risk["safety_reason"])

    def test_the_writers_case_change_decides_a_split_word(self) -> None:
        # The writer marked a word start inside the verb (cleaR...), not at the split: camelCase decides.
        self.assertIsNone(concrete_path_risk("GET", "/reports/cleaRinghouse"))
        self.assertIsNone(concrete_path_risk("GET", "/reports/clearingHouse"))
        self.assertIsNotNone(concrete_path_risk("POST", "/reports/clearinghouse"))

    def test_an_unparseable_target_is_refused(self) -> None:
        risk = scan_safety.target_path_risk("http://[::1/admin/impersonate")
        self.assertIsNotNone(risk)

    def test_a_write_body_too_large_to_check_is_refused(self) -> None:
        body = {"items": [{"a": index} for index in range(scan_safety._BODY_MAX_NODES)]}
        risk = scan_safety.write_method_override_risk("PATCH", "http://127.0.0.1:9/x", body)
        self.assertIsNotNone(risk)
        self.assertIsNotNone(scan_safety.write_method_override_risk("PAT CH", "http://127.0.0.1:9/x"))
        self.assertIsNone(scan_safety.write_method_override_risk("PATCH", "http://127.0.0.1:9/x", {"a": 1}))


class AuditorEdgeTests(unittest.TestCase):
    def auditor(self, paths, **options):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        spec = {"openapi": "3.0.3", "info": {"title": "edges", "version": "1"}, "paths": paths}
        path = Path(folder.name) / "openapi.json"
        path.write_text(json.dumps(spec), encoding="utf-8")
        return APISentinelAuditor(str(path), "http://127.0.0.1:9", request_delay=0, identities_config=IDENTITIES,
                                  offline=True, **options, authorize_unverified_reads=True)

    def test_a_post_path_that_cannot_be_decoded_is_refused(self) -> None:
        auditor = self.auditor({"/reports/search": {"post": {"operationId": "searchReports", "responses": OK}}},
                               bola_config={"POST /reports/search": {"read_only": True, "body": {"q": 1}}})
        self.assertIsNone(auditor._post_declaration_risk("http://127.0.0.1:9/reports/search"))
        risk = auditor._post_declaration_risk("http://127.0.0.1:9/reports/%FFsearch")
        self.assertIsNotNone(risk)
        assert risk is not None
        self.assertEqual(risk["safety_signal"], "post_read_only_declaration")
        self.assertIsNotNone(auditor._post_declaration_risk("http://127.0.0.1:10/reports/search"))

    def test_the_plan_decides_a_head_operation_from_its_filled_values(self) -> None:
        kind = {"name": "kind", "in": "path", "required": True, "schema": {"type": "string"}}
        paths = {"/reports/{kind}": {"head": {"operationId": "headReport", "parameters": [kind], "responses": OK}},
                 "/files/{name}": {"head": {"operationId": "headFile", "responses": OK,
                                            "parameters": [{"name": "name", "in": "matrix", "required": True}]}}}
        auditor = self.auditor(paths, parameter_values={"HEAD /reports/{kind}": {"owner": {"kind": "purgeall"},
                                                                                "visitor": {"kind": "summary"}}})
        plan = {entry["endpoint"]: entry for entry in auditor.build_plan()["operations"]}
        self.assertTrue(plan["HEAD /reports/{kind}"].get("safety_blocked"))
        self.assertEqual(plan["HEAD /reports/{kind}"]["check"], "UNSUPPORTED")
        # A HEAD URL that cannot be built gets no policy decision; it is never sent either way.
        self.assertFalse(plan["HEAD /files/{name}"].get("safety_blocked"))
        self.assertEqual(plan["HEAD /files/{name}"]["reason_category"], "detector_unimplemented")


if __name__ == "__main__":
    unittest.main()
