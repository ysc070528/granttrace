"""Identity credentials read from environment variables (``${NAME}`` under identities)."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from granttrace import cli
from granttrace.env_refs import EnvironmentReferenceError, expand_identity_references, identity_references
from granttrace.mock_server import TargetMockHandler

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "examples" / "mock-server" / "openapi.json"
CONFIG = ROOT / "examples" / "mock-server" / "config.json"
OWNER_SECRET = "owner-env-secret-7d1c9a"
VISITOR_SECRET = "visitor-env-secret-41be20"


def call(argv, environ):
    stdout, stderr = io.StringIO(), io.StringIO()
    with mock.patch.dict("os.environ", environ, clear=False), \
            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = cli.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class ExpansionTests(unittest.TestCase):
    def test_references_are_replaced_anywhere_under_identities(self):
        config = {
            "identities": {
                "owner": {"id": "${OWNER_ID}", "token": "Bearer ${OWNER_TOKEN}",
                          "headers": {"X-Tenant": "t-${TENANT}-x"}},
                "visitor": {"id": 2, "token": None, "parameters": {"session": "${VISITOR_COOKIE}"}},
                "anonymous": {},
                "roles": {"admin": {"id": "a", "headers": {"X-Keys": "${A}:${B}"}}},
            },
        }
        environ = {"OWNER_ID": "1001", "OWNER_TOKEN": "abc", "TENANT": "7", "VISITOR_COOKIE": "s=1", "A": "x", "B": "y"}
        expanded = expand_identity_references(config, environ)
        self.assertEqual(expanded["identities"]["owner"],
                         {"id": "1001", "token": "Bearer abc", "headers": {"X-Tenant": "t-7-x"}})
        self.assertEqual(expanded["identities"]["visitor"]["parameters"], {"session": "s=1"})
        self.assertEqual(expanded["identities"]["roles"]["admin"]["headers"], {"X-Keys": "x:y"})
        self.assertEqual(config["identities"]["owner"]["token"], "Bearer ${OWNER_TOKEN}", "input was modified")

    def test_only_identities_are_expanded(self):
        config = {"identities": {"owner": {"token": "${T}"}},
                  "parameter_values": {"GET /x/{id}": {"owner": {"id": "${T}"}}},
                  "description": "${T}"}
        expanded = expand_identity_references(config, {"T": "v"})
        self.assertEqual(expanded["identities"]["owner"]["token"], "v")
        self.assertEqual(expanded["parameter_values"], config["parameter_values"])
        self.assertEqual(expanded["description"], "${T}")

    def test_a_configuration_without_references_is_returned_as_is(self):
        config = {"identities": {"owner": {"token": "Bearer literal $ value"}}}
        self.assertIs(expand_identity_references(config, {}), config)
        not_a_mapping: list = []
        self.assertIs(expand_identity_references(not_a_mapping, {}), not_a_mapping)

    def test_dollar_dollar_brace_is_a_literal(self):
        config = {"identities": {"owner": {"token": "a$${B}c"}}}
        self.assertEqual(expand_identity_references(config, {})["identities"]["owner"]["token"], "a${B}c")

    def test_values_are_not_expanded_twice(self):
        config = {"identities": {"owner": {"token": "${A}"}}}
        self.assertEqual(expand_identity_references(config, {"A": "${B}", "B": "no"})["identities"]["owner"]["token"],
                         "${B}")

    def test_unset_empty_and_malformed_references_are_errors_that_name_no_value(self):
        config = {"identities": {"owner": {"token": "Bearer ${MISSING}", "headers": {"K": "${EMPTY}"}},
                                 "visitor": {"token": "${not closed"}}}
        with self.assertRaises(EnvironmentReferenceError) as raised:
            expand_identity_references(config, {"EMPTY": "", "OTHER": "do-not-print"})
        message = str(raised.exception)
        self.assertIn("environment variable MISSING is not set (in identities.owner.token)", message)
        self.assertIn("environment variable EMPTY is empty (in identities.owner.headers.K)", message)
        self.assertIn("'${' must start a reference such as ${NAME}; write $${ for a literal "
                      "(in identities.visitor.token)", message)
        self.assertIn("no requests were sent", message)
        self.assertNotIn("do-not-print", message)
        self.assertIsInstance(raised.exception, ValueError)

    def test_identity_references_lists_paths_and_names(self):
        config = {"identities": {"owner": {"token": "Bearer ${OWNER_TOKEN}"}, "visitor": {"headers": {"K": "${K}"}}}}
        self.assertEqual(identity_references(config),
                         [("identities.owner.token", "OWNER_TOKEN"), ("identities.visitor.headers.K", "K")])
        self.assertEqual(identity_references({"identities": "x"}), [])


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="granttrace-env-"))
        config = json.loads(CONFIG.read_text(encoding="utf-8"))
        self.literal_owner = config["identities"]["owner"]["token"]
        self.literal_visitor = config["identities"]["visitor"]["token"]
        config["identities"]["owner"]["token"] = "${GT_TEST_OWNER_TOKEN}"
        config["identities"]["visitor"]["token"] = "${GT_TEST_VISITOR_TOKEN}"
        config.pop("$schema", None)
        self.config = self.folder / "config.json"
        self.config.write_text(json.dumps(config), encoding="utf-8")

    def tearDown(self):
        for path in sorted(self.folder.rglob("*"), reverse=True):
            path.unlink() if path.is_file() else path.rmdir()
        self.folder.rmdir()

    def test_validate_reports_an_unset_variable_by_name(self):
        with mock.patch("socket.socket", side_effect=AssertionError("network opened")):
            code, stdout, stderr = call(["validate", "--spec", str(SPEC), "--config", str(self.config), "-q"],
                                        {"GT_TEST_OWNER_TOKEN": OWNER_SECRET})
        self.assertEqual(code, 2)
        self.assertIn("environment variable GT_TEST_VISITOR_TOKEN is not set", stderr)
        self.assertNotIn(OWNER_SECRET, stdout + stderr)

    def test_validate_names_the_variables_it_read(self):
        code, stdout, stderr = call(["validate", "--spec", str(SPEC), "--config", str(self.config), "-q"],
                                    {"GT_TEST_OWNER_TOKEN": OWNER_SECRET, "GT_TEST_VISITOR_TOKEN": VISITOR_SECRET})
        self.assertEqual(code, 0, stderr)
        self.assertIn("read from environment variables: GT_TEST_OWNER_TOKEN, GT_TEST_VISITOR_TOKEN", stderr)
        self.assertNotIn(OWNER_SECRET, stdout + stderr)

    def test_scan_uses_the_variables_and_keeps_them_out_of_every_output(self):
        TargetMockHandler.reset_database()
        server = ThreadingHTTPServer(("127.0.0.1", 0), TargetMockHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        html, report, sarif = self.folder / "r.html", self.folder / "r.json", self.folder / "r.sarif"
        try:
            code, stdout, stderr = call(
                ["scan", "--spec", str(SPEC), "--config", str(self.config), "-q", "--delay", "0",
                 "--target", f"http://127.0.0.1:{server.server_port}",
                 "-o", str(html), "--export-json", str(report), "--export-sarif", str(sarif)],
                # The mock server accepts its own example tokens; read them from the environment instead.
                {"GT_TEST_OWNER_TOKEN": self.literal_owner, "GT_TEST_VISITOR_TOKEN": self.literal_visitor})
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
        self.assertEqual(code, 0, stderr)
        self.assertIn("Confirmed findings (1):", stdout)
        outputs = stdout + stderr + html.read_text(encoding="utf-8") + report.read_text(encoding="utf-8") \
            + sarif.read_text(encoding="utf-8")
        secret = self.literal_owner.split()[-1]
        self.assertNotIn(secret, outputs)
        self.assertNotIn(self.literal_visitor.split()[-1], outputs)

    def test_plan_with_a_missing_variable_stops_before_the_plan(self):
        code, stdout, stderr = call(["plan", "--spec", str(SPEC), "--config", str(self.config), "-q"], {})
        self.assertEqual(code, 2)
        self.assertIn("GT_TEST_OWNER_TOKEN is not set", stderr)
        self.assertNotIn('"requests_sent"', stdout)


if __name__ == "__main__":
    unittest.main()
