"""The auditor's frozen read-policy dataclasses import on every supported Python.

Python 3.11's dataclasses refuse a field default that cannot be hashed (``MappingProxyType({})``);
3.12 made mapping proxies hashable when their mapping is, and 3.9 and 3.10 only refuse list, dict
and set, so a suite run on those versions alone does not see it. This test applies 3.11's rule on
every version: a plain default must hash, anything mutable is built per instance.
"""

from __future__ import annotations

import dataclasses
import unittest

from granttrace import auditor


class DataclassDefaultTests(unittest.TestCase):
    def test_every_plain_default_of_the_read_policy_dataclasses_is_hashable(self) -> None:
        for cls in (auditor._ReadPolicy, auditor._ReadSafetyCache, auditor._MethodRoutes):
            for field in dataclasses.fields(cls):
                if field.default is dataclasses.MISSING:
                    continue
                with self.subTest(cls=cls.__name__, field=field.name):
                    hash(field.default)

    def test_instances_do_not_share_a_mutable_default(self) -> None:
        first = auditor._ReadSafetyCache(None, (), {})  # type: ignore[arg-type]
        second = auditor._ReadSafetyCache(None, (), {})  # type: ignore[arg-type]
        self.assertEqual({}, dict(first.decisions))
        self.assertEqual(auditor._ReadPolicy(), first.policy)
        self.assertIsNot(first.decisions, second.decisions)


if __name__ == "__main__":
    unittest.main()
