"""The documented summary rule is the rule granttrace.scan_safety.read_evidence applies (D2).

A summary never supplies read evidence and does not have to lead with a read verb: it vetoes a
GET, HEAD or declared read-only POST only when it matches an existing write or side-effect rule.
README.md and SECURITY.md say so; README.zh-CN.md and docs/configuration.zh-CN.md said that the summary
must describe a read, lead with a read verb or agree with the operationId, which promised that
operations the policy sends would be refused. No current document may say that, in either language.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from granttrace.scan_safety import classify_read_operation

ROOT = Path(__file__).resolve().parents[1]

# Records of earlier reviews and releases describe what was true then.
RECORDS = ("docs/history/", "docs/audits/", "tests/data/", "CHANGELOG.md")

# A summary that "must" (须) be read or consistent, or that "states a read" (表明读取), in Chinese;
# the two English phrasings the read policy replaced.
OVERSTATEMENTS = (
    re.compile(r"summary[^。；\n]{0,30}须[^。；\n]{0,12}(读取|一致)"),
    re.compile(r"summary[^。；\n]{0,12}表明读取"),
    re.compile(r"operationId \(and summary, if it has one\) describe a read"),
    re.compile(r"its summary if present, lead with a read verb"),
)


def current_documents():
    for path in sorted(ROOT.rglob("*.md")):
        relative = path.relative_to(ROOT).as_posix()
        if relative.startswith((".", "build/", "dist/")) or "/." in relative:
            continue
        if relative.startswith(RECORDS):
            continue
        yield relative, " ".join(path.read_text(encoding="utf-8").split())


class SummaryRuleDocumentationTests(unittest.TestCase):
    def test_no_document_requires_the_summary_to_describe_a_read(self) -> None:
        for relative, text in current_documents():
            for pattern in OVERSTATEMENTS:
                with self.subTest(document=relative, pattern=pattern.pattern):
                    self.assertIsNone(pattern.search(text))

    def test_every_language_states_the_summary_is_only_a_veto(self) -> None:
        readme_en = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
        readme_zh = " ".join((ROOT / "README.zh-CN.md").read_text(encoding="utf-8").split())
        security = " ".join((ROOT / "SECURITY.md").read_text(encoding="utf-8").split())
        configuration = " ".join((ROOT / "docs/configuration.zh-CN.md").read_text(encoding="utf-8").split())
        configuration_en = " ".join((ROOT / "docs/configuration.md").read_text(encoding="utf-8").split())
        policy_doc = " ".join((ROOT / "docs/read-only-request-policy.md").read_text(encoding="utf-8").split())
        self.assertIn("A summary never turns an UNKNOWN operation into a read", readme_en)
        self.assertIn("specification_metadata_clearance", readme_en)
        self.assertIn("A summary never turns an UNKNOWN operation into a read", security)
        self.assertIn("specification_metadata_clearance", security)
        self.assertIn("summary 不能把 UNKNOWN 操作变为读取", readme_zh)
        self.assertIn("specification_metadata_clearance", readme_zh)
        self.assertIn("summary 不能把 UNKNOWN 操作变为读取", configuration)
        self.assertIn("summary 不提供读取证据，只在命中写入或副作用规则时否决", configuration)
        self.assertIn("被动语态", configuration)
        self.assertIn("A summary never turns an UNKNOWN operation into a read", configuration_en)
        self.assertIn("specification_metadata_clearance", configuration_en)
        self.assertIn("in the passive voice", configuration_en)
        self.assertIn("For `read_evidence()`, a summary never supplies read evidence", policy_doc)

    def test_summary_never_promotes_unknown_but_can_clear_path_homograph_with_read_operation_id(self) -> None:
        unknown = classify_read_operation({"method": "GET", "path": "/users/{id}", "operation_id": "userProfile",
                                           "summary": "Get user details"})
        self.assertEqual(unknown["risk_class"], "UNKNOWN")
        refused = classify_read_operation({"method": "GET", "path": "/markets/{id}/open", "operation_id": "getMarket"})
        self.assertEqual(refused["risk_class"], "WRITE")
        cleared = classify_read_operation({"method": "GET", "path": "/markets/{id}/open", "operation_id": "getMarket",
                                           "summary": "Open interest for the market"})
        self.assertEqual(cleared["risk_class"], "READ")
        self.assertEqual(cleared["authorization_source"], "specification_metadata_clearance")

    def test_the_operations_the_old_wording_refused_are_read(self) -> None:
        # If the policy ever starts reading these summaries, the documents above must change with it.
        for method, path, operation_id, summary in (
            ("GET", "/users/{id}", "getUser", "User details"),
            ("GET", "/jobs/{id}", "getJob", "The job is permanently deleted"),
            ("POST", "/api/documents/search", "searchDocuments", "Document filter criteria"),
        ):
            with self.subTest(operation_id=operation_id, summary=summary):
                decision = classify_read_operation(
                    {"method": method, "path": path, "operation_id": operation_id, "summary": summary})
                self.assertEqual(decision["risk_class"], "READ")
                self.assertEqual(decision["authorization_source"], "policy:read_evidence")


if __name__ == "__main__":
    unittest.main()
