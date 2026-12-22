"""Inputs that used to lose operations or settings without a trace are errors.

``json`` and PyYAML keep the last value of a repeated key, a path item whose
``$ref`` never resolved was dropped, and any JSON file was accepted as a
specification without operations. Each of these made a scan look complete
while it tested less than the files on disk describe.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Tuple
from unittest.mock import patch

from granttrace.cli import main
from granttrace.models import unique_json_loads
from granttrace.parser import OpenAPIParser
from granttrace.remote_refs import RemoteRefConfig, RemoteRefFetcher, RemoteRefResolutionError
from granttrace.yaml_safety import YAMLDuplicateKeyError, safe_load_yaml

INFO = {"title": "t", "version": "1"}
IDENTITIES = {
    "owner": {"token": "Bearer owner-token"},
    "visitor": {"token": "Bearer visitor-token"},
    "anonymous": {},
}


def operation(name: str) -> Dict[str, Any]:
    return {"get": {"operationId": name, "responses": {"200": {"description": "ok"}}}}


class InputTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def write(self, name: str, content: Any, encoding: str = "utf-8") -> str:
        path = self.directory / name
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding=encoding)
        return str(path)

    def spec(self, paths: Any, name: str = "openapi.json", **extra: Any) -> str:
        return self.write(name, {"openapi": "3.0.3", "info": INFO, "paths": paths, **extra})

    def run_cli(self, *arguments: str) -> Tuple[int, str]:
        stderr = io.StringIO()
        with patch("socket.socket", side_effect=AssertionError("no request may be sent")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            code = main(list(arguments))
        return code, stderr.getvalue()

    def assert_every_command_rejects(self, spec: str, config: str, *expected: str) -> None:
        scan = ["scan", "--spec", spec, "--config", config, "--target", "http://127.0.0.1:9",
                "-o", str(self.directory / "report.html")]
        for command in (["validate", "--spec", spec, "--config", config],
                        ["plan", "--spec", spec, "--config", config], scan):
            with self.subTest(command=command[0]):
                code, stderr = self.run_cli(*command)
                self.assertEqual(code, 2)
                for text in expected:
                    self.assertIn(text, stderr)
                self.assertNotIn("Traceback", stderr)
        self.assertFalse((self.directory / "report.html").exists())


class UniqueJSONTests(unittest.TestCase):
    def test_error_points_at_the_repeated_key_without_quoting_it(self) -> None:
        cases = {
            '{"a": 1,\n "secret": 2, "secret": 3}': (2, 15),
            '{"a": {"b": 1}, "c": {"b": 1, "b": 2}}': (1, 31),
            # The outer key repeats first in the text, although the inner object is complete earlier.
            '{"a": 1, "a": {"b": 1, "b": 2}}': (1, 10),
            # Escapes spell the same key; braces, quotes and colons inside strings are only text.
            '{"a": "} \\" : {", "\\u0061": 1}': (1, 19),
            '[{"a": 1}, {"a": 1, "a" : 1}]': (1, 21),
        }
        for text, position in cases.items():
            with self.subTest(text=text):
                with self.assertRaisesRegex(json.JSONDecodeError, "^Object repeats a key: line") as caught:
                    unique_json_loads(text)
                self.assertEqual((caught.exception.lineno, caught.exception.colno), position)
                self.assertNotIn("secret", str(caught.exception))

    def test_equal_keys_of_different_objects_are_fine(self) -> None:
        text = '{"a": {"a": 1}, "b": [{"a": 1}, {"a": "a"}], "A": "\\"a\\": 1"}'
        self.assertEqual(unique_json_loads(text), json.loads(text))


class RepeatedKeyTests(InputTestCase):
    # The repeated entry replaces the first one in a plain json.loads: GET /orders disappears.
    SPEC = ('{"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {\n'
            '"/orders": {"get": {"operationId": "listOrders", "responses": {}}},\n'
            '"/orders": {"patch": {"responses": {}}}}}')
    YAML = ("openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n"
            "  /orders:\n    get: {operationId: listOrders, responses: {}}\n"
            "  /orders:\n    patch: {responses: {}}\n")

    def test_specification(self) -> None:
        config = self.write("config.json", {"identities": IDENTITIES})
        for name, text, position in (("openapi.json", self.SPEC, "line 3 column 1"),
                                     ("openapi.yaml", self.YAML, "line 6 column 3")):
            with self.subTest(name=name):
                self.assert_every_command_rejects(self.write(name, text), config, name, "repeats a key", position)

    def test_configuration(self) -> None:
        spec = self.spec({"/orders/{id}": operation("getOrder")})
        # The second list would silently replace the members that are allowed to read the resource.
        config = self.write("config.json", json.dumps({"identities": IDENTITIES})[:-1] + (
            ', "bola": {"GET /orders/{id}": {"members": ["owner"],\n"members": ["owner", "visitor"]}}}'))
        self.assert_every_command_rejects(spec, config, "config.json", "repeats a key", "line 2 column 1")

    def test_referenced_local_document_is_named(self) -> None:
        for name, text in (("models.json", '{"Order": {"type": "object"},\n"Order": {}}'),
                           ("models.yaml", "Order: {type: object}\nOrder: {}\n")):
            with self.subTest(name=name):
                self.write(name, text)
                spec = self.spec({"/orders": {"patch": {"requestBody": {"content": {"application/json": {
                    "schema": {"$ref": name + "#/Order"}}}}, "responses": {}}}})
                with self.assertRaisesRegex(ValueError, name + ".*repeats a key: line 2 column 1"):
                    OpenAPIParser(spec).get_endpoints()

    def test_remote_document_leaves_the_reference_unresolved(self) -> None:
        url = "https://schemas.example.com/orders"
        for text in ('{"a": 1, "a": 2}', "a: 1\na: 2\n"):
            with self.subTest(text=text):
                with self.assertRaisesRegex(RemoteRefResolutionError, "repeats a key"):
                    RemoteRefFetcher._parse_schema_content(text, url)

    def test_yaml_merge_keys_and_overrides_are_not_repetitions(self) -> None:
        text = ("base: &base {a: 1, b: 1}\nmore: &more {c: 1}\n"
                "one: {<<: *base, b: 2}\ntwo:\n  <<: *base\n  <<: *more\n  a: 3\n")
        loaded = safe_load_yaml(text)
        self.assertEqual(loaded["one"], {"a": 1, "b": 2})
        self.assertEqual(loaded["two"]["a"], 3)
        # Status codes: YAML reads 200 and "200" as two different keys.
        self.assertEqual(safe_load_yaml('200: a\n"200": b\n'), {200: "a", "200": "b"})
        with self.assertRaisesRegex(YAMLDuplicateKeyError, "line 3 column 4"):
            safe_load_yaml("- {c: 1}\n- {c: 1,\n   c: 2}\n")


class PathItemReferenceTests(InputTestCase):
    def test_unresolvable_reference_is_an_error(self) -> None:
        cycle = {"/ok": operation("getOk"), "/a": {"$ref": "#/paths/~1b"}, "/b": {"$ref": "#/paths/~1a"}}
        config = self.write("config.json", {"identities": IDENTITIES})
        self.assert_every_command_rejects(
            self.spec(cycle), config, "Path item '/a' $ref '#/paths/~1b' could not be fully resolved")
        for target, kind in (([1], "list"), (None, "NoneType"), ("text", "str")):
            with self.subTest(target=target):
                spec = self.spec({"/ok": operation("getOk"), "/c": {"$ref": "#/x-item"}}, **{"x-item": target})
                with self.assertRaisesRegex(ValueError, f"Path item '/c' .* resolved to non-object: {kind}"):
                    OpenAPIParser(spec).get_endpoints()

    def test_cycle_with_reference_siblings_is_an_error(self) -> None:
        spec = self.write("openapi.json", {
            "openapi": "3.1.0", "info": INFO, "paths": {"/a": {"$ref": "#/components/pathItems/B"}},
            "components": {"pathItems": {"B": {"$ref": "#/components/pathItems/C", "summary": "s"},
                                         "C": {"$ref": "#/components/pathItems/B"}}}})
        with self.assertRaisesRegex(ValueError, "could not be fully resolved"):
            OpenAPIParser(spec).get_endpoints()

    def test_remote_reference_to_a_non_object_stays_visible(self) -> None:
        spec = self.spec({"/ok": operation("getOk"),
                          "/a": {"$ref": "https://schemas.example.com/paths.json#/list"}})
        config = RemoteRefConfig.create(allow_remote_refs=True, remote_ref_hosts=["schemas.example.com"])
        with patch.object(RemoteRefFetcher, "fetch_document", return_value={"list": [1]}):
            endpoints = OpenAPIParser(spec, remote_ref_config=config).get_endpoints()
        self.assertEqual([endpoint["path"] for endpoint in endpoints], ["/ok", "/a"])
        self.assertIn("resolved to non-object: list", endpoints[1]["unresolved_schema_error"])

    def test_valid_reference_still_resolves(self) -> None:
        spec = self.spec({"/ok": operation("getOk"), "/alias": {"$ref": "#/paths/~1ok"}})
        self.assertEqual([endpoint["path"] for endpoint in OpenAPIParser(spec).get_endpoints()], ["/ok", "/alias"])


class SpecificationWithoutOperationsTests(InputTestCase):
    def test_file_that_is_not_openapi_is_rejected(self) -> None:
        # For example the configuration given twice, or a package manifest.
        config = self.write("config.json", {"identities": IDENTITIES})
        self.assert_every_command_rejects(config, config, "is not an OpenAPI document")
        code, stderr = self.run_cli("init", str(self.directory / "draft.json"), "--spec", config)
        self.assertEqual(code, 2)
        self.assertIn("is not an OpenAPI document", stderr)
        self.assertFalse((self.directory / "draft.json").exists())

    def test_specification_without_operations_warns(self) -> None:
        config = self.write("config.json", {"identities": IDENTITIES})
        warning = "[WARN] The specification declares no operation"
        for paths in ({}, None, [], {"/a": None}):
            with self.subTest(paths=paths):
                code, stderr = self.run_cli("plan", "--spec", self.spec(paths), "--config", config)
                self.assertEqual(code, 0)
                self.assertIn(warning, stderr)
        _, stderr = self.run_cli("plan", "--spec", self.spec({"/a": operation("getA")}), "--config", config)
        self.assertNotIn(warning, stderr)


class ConfigurationFileTests(InputTestCase):
    def test_byte_order_mark_is_accepted(self) -> None:
        # Windows PowerShell 5.1 writes one with -Encoding UTF8; the specification loader always accepted it.
        spec = self.spec({"/a": operation("getA")})
        config = self.write("config.json", {"identities": IDENTITIES}, encoding="utf-8-sig")
        self.assertTrue(Path(config).read_bytes().startswith(b"\xef\xbb\xbf"))
        for command in ("validate", "plan"):
            with self.subTest(command=command):
                code, stderr = self.run_cli(command, "--spec", spec, "--config", config)
                self.assertEqual(code, 0, stderr)

    def test_excessive_nesting_is_reported_without_a_traceback(self) -> None:
        spec = self.spec({"/a": operation("getA")})
        config = self.write("config.json", '{"a":' * 100_000 + "1" + "}" * 100_000)
        # How deep json can go depends on the interpreter and its stack. Where it can read this file, the
        # validator refuses the nesting.
        self.assert_every_command_rejects(spec, config, "[ERROR]", " nest")
        with patch("granttrace.cli.unique_json_loads", side_effect=RecursionError):
            self.assert_every_command_rejects(spec, config, "[ERROR]", "the JSON is nested too deeply")


if __name__ == "__main__":
    unittest.main()
