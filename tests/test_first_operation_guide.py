"""docs/first-operation.md walks one operation from UNKNOWN to an operator authorization.

The guide quotes the checklist and both plans of examples/first-operation/. If a change to the read
policy made the sample operation READ, or changed what the plans record, the guide would describe
output that GrantTrace no longer produces; these tests run the guide's commands offline instead.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from granttrace import cli

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "first-operation"
SPEC = SAMPLE / "openapi.yaml"
CONFIG = SAMPLE / "config.example.json"
OPERATION = "GET /orders/{order_id}"


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue() + err.getvalue()


class FirstOperationGuideTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())

    def plan(self, config: Path) -> dict:
        output = self.directory / f"plan-{config.stem}.json"
        code, _ = run(["plan", "--quiet", "--spec", str(SPEC), "--config", str(config),
                       "--export-json", str(output)])
        self.assertEqual(code, 0)
        return json.loads(output.read_text(encoding="utf-8"))

    def test_init_lists_the_sample_operation_for_review(self):
        draft = self.directory / "config.local.json"
        code, console = run(["init", "--quiet", "--spec", str(SPEC), str(draft)])
        self.assertEqual(code, 0)
        self.assertIn("1 GET/HEAD operation(s) have no read evidence", console)
        checklist = json.loads((self.directory / "config.local.checklist.json").read_text(encoding="utf-8"))
        review = checklist["read_authorization_review"]
        self.assertEqual(review["pending"], [
            {"operation": OPERATION, "risk_class": "UNKNOWN", "reason": "operation_id_not_read"}])
        self.assertEqual(review["not_releasable"], [])

    def test_the_plan_blocks_the_operation_until_it_is_authorized(self):
        before = json.loads(CONFIG.read_text(encoding="utf-8"))
        before["read_authorizations"] = []
        before_path = self.directory / "config-before.json"
        before_path.write_text(json.dumps(before), encoding="utf-8")

        plan = self.plan(before_path)
        self.assertEqual(plan["requests_sent"], 0)
        [operation] = plan["operations"]
        self.assertEqual((operation["endpoint"], operation["risk_class"], operation["safety_signal"]),
                         (OPERATION, "UNKNOWN", "unverified_read"))
        self.assertTrue(operation["safety_blocked"])
        self.assertEqual(plan["read_authorization"]["unverified_authorized"], [])

        plan = self.plan(CONFIG)
        self.assertEqual(plan["requests_sent"], 0)
        [operation] = plan["operations"]
        self.assertEqual(operation["authorization_source"], "operator_authorization")
        self.assertFalse(operation["writes_enabled"])
        record = plan["read_authorization"]
        self.assertFalse(record["blanket_authorization"])
        self.assertEqual(record["operator_authorizations"], [OPERATION])
        self.assertEqual(record["unverified_authorized"], [
            {"endpoint": OPERATION, "authorization_source": "operator_authorization", "requests_attempted": 0}])

    def test_the_guides_name_the_sample_operation_id(self):
        operation_id = "order_details"
        self.assertIn(f"operationId: {operation_id}", SPEC.read_text(encoding="utf-8"))
        for guide in ("docs/first-operation.md", "docs/first-operation.zh-CN.md"):
            with self.subTest(guide=guide):
                self.assertIn(f"`operationId: {operation_id}`", (ROOT / guide).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
