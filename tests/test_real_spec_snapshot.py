"""The read-only policy's decisions on real OpenAPI specifications are pinned.

tests/data/real_specs holds the GET and HEAD operations of public specifications (crAPI, VAmPI,
Swagger Petstore, GitHub, Stripe, NetBox, Azure Compute and Storage) and expected.json, the class read_decision gives each
one. A rule change that moves any of them fails here with the list of moved operations; a WRITE
that becomes READ or UNKNOWN is reported first, as a weaker safety decision. After an intended
change, run ``python scripts/update_real_spec_snapshot.py`` and review the rewritten snapshot.
"""

from __future__ import annotations

import unittest
from typing import Dict, List, Tuple

from granttrace.scan_safety import read_decision
from scripts.update_real_spec_snapshot import (
    UPDATE_COMMAND,
    changes,
    classify,
    fixture_names,
    load_expected,
    load_fixture,
    operation_key,
)

_SHOWN = 40


def _report(name: str, moved: List[Tuple[str, str, str]]) -> str:
    weaker = [item for item in moved if item[1] == "WRITE"]
    lines = [f"{name}: {len(moved)} operation(s) changed class ({len(weaker)} weaker: WRITE -> READ/UNKNOWN)"]
    for key, old, new in (weaker + [item for item in moved if item[1] != "WRITE"])[:_SHOWN]:
        lines.append(f"  {'WEAKER ' if old == 'WRITE' else ''}{key}: {old} -> {new}")
    if len(moved) > _SHOWN:
        lines.append(f"  ... and {len(moved) - _SHOWN} more")
    lines.append(f"If the change is intended, run `{UPDATE_COMMAND}` and review the diff of expected.json.")
    return "\n".join(lines)


class RealSpecSnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.expected = load_expected()["specs"]
        cls.fixtures = {name: load_fixture(name) for name in fixture_names()}
        cls.actual: Dict[str, Dict[str, str]] = {
            name: classify(fixture["operations"]) for name, fixture in cls.fixtures.items()}

    def test_every_fixture_has_a_snapshot(self) -> None:
        self.assertEqual(sorted(self.fixtures), sorted(self.expected),
                         f"fixtures and expected.json list different specifications; run `{UPDATE_COMMAND}`")

    def test_no_write_is_weakened(self) -> None:
        for name, actual in self.actual.items():
            with self.subTest(spec=name):
                moved = changes(self.expected.get(name, {}).get("operations", {}), actual)
                weaker = [item for item in moved if item[1] == "WRITE"]
                self.assertEqual(weaker, [], _report(name, weaker))

    def test_every_operation_keeps_its_class(self) -> None:
        for name, actual in self.actual.items():
            with self.subTest(spec=name):
                moved = changes(self.expected.get(name, {}).get("operations", {}), actual)
                self.assertEqual(moved, [], _report(name, moved))

    def test_counts_match_the_operations(self) -> None:
        for name, entry in self.expected.items():
            with self.subTest(spec=name):
                classes = list(entry["operations"].values())
                self.assertEqual(entry["counts"], {cls: classes.count(cls) for cls in ("READ", "UNKNOWN", "WRITE")})

    def test_allowed_follows_the_class_with_and_without_the_blanket_authorization(self) -> None:
        # Default: only READ is sent. --authorize-unverified-reads: UNKNOWN GET/HEAD as well, never WRITE.
        for name, fixture in self.fixtures.items():
            for operation in fixture["operations"]:
                key = operation_key(operation)
                default = read_decision(dict(operation))
                blanket = read_decision(dict(operation), blanket=True)
                with self.subTest(spec=name, operation=key):
                    self.assertEqual(default["allowed"], default["risk_class"] == "READ")
                    self.assertEqual(blanket["allowed"], blanket["risk_class"] in ("READ", "UNKNOWN"))

    def test_case_study_endpoints(self) -> None:
        # docs/case-studies: the crAPI findings are read by default; VAmPI's are UNKNOWN and
        # authorized in examples/vampi/prepare_config.py; state-changing GETs stay WRITE.
        expected = {
            ("crapi", "GET /workshop/api/shop/orders/{order_id}"): "READ",
            ("crapi", "GET /workshop/api/mechanic/mechanic_report"): "READ",
            ("crapi", "GET /workshop/api/mechanic/receive_report"): "WRITE",
            ("crapi", "GET /identity/api/v2/user/videos/convert_video"): "WRITE",
            ("vampi", "GET /me"): "UNKNOWN",
            ("vampi", "GET /users/v1/_debug"): "UNKNOWN",
            ("vampi", "GET /createdb"): "WRITE",
            ("vampi", "GET /books/v1/{book_title}"): "READ",
            ("petstore", "GET /user/logout"): "WRITE",
            # Azure's <Resource>_Get naming is read evidence (a regression once stripped "_Get").
            ("azure_compute", "GET /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/"
                              "Microsoft.Compute/virtualMachines/{vmName}"): "READ",
            ("azure_storage", "GET /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/"
                              "Microsoft.Storage/storageAccounts/{accountName}"): "READ",
        }
        for (name, key), cls in expected.items():
            with self.subTest(spec=name, operation=key):
                self.assertEqual(self.actual[name].get(key), cls)


if __name__ == "__main__":
    unittest.main()
