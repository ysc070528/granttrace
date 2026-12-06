"""GrantTrace 3.0 command line: commands, the required scan target, the console summary and packaging."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from granttrace import cli
from granttrace.mock_server import TargetMockHandler

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "examples" / "mock-server" / "openapi.json"
CONFIG = ROOT / "examples" / "mock-server" / "config.json"


def call(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    code = None
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            code = cli.main(argv)
        except SystemExit as exited:  # argparse usage errors and --help
            code = exited.code
    return code, stdout.getvalue(), stderr.getvalue()


@contextlib.contextmanager
def mock_target():
    TargetMockHandler.reset_database()
    server = ThreadingHTTPServer(("127.0.0.1", 0), TargetMockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@contextlib.contextmanager
def no_network():
    with mock.patch("socket.socket", side_effect=AssertionError("network opened")), \
            mock.patch("socket.create_connection", side_effect=AssertionError("network opened")):
        yield


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(tempfile.mkdtemp(prefix="granttrace-v300-"))

    def tearDown(self):
        for path in sorted(self.folder.rglob("*"), reverse=True):
            path.unlink() if path.is_file() else path.rmdir()
        self.folder.rmdir()

    def test_scan_requires_a_target_before_reading_anything(self):
        with no_network(), mock.patch.object(cli, "_load_scan_configuration",
                                             side_effect=AssertionError("configuration read")):
            code, _, stderr = call(["scan", "--spec", str(SPEC), "--config", str(CONFIG)])
        self.assertEqual(code, 2)
        self.assertIn("--target", stderr)

    def test_flag_form_scan_without_target_is_refused_before_any_request(self):
        output = self.folder / "report.html"
        with no_network():
            code, _, stderr = call(["--spec", str(SPEC), "--config", str(CONFIG), "-o", str(output)])
        self.assertEqual(code, 2)
        self.assertIn("A scan needs --target <URL>", stderr)
        self.assertIn("granttrace plan", stderr)
        self.assertFalse(output.exists())

    def test_init_command_writes_the_same_draft_as_the_flag_form(self):
        by_command, by_flag = self.folder / "command.json", self.folder / "flag.json"
        self.assertEqual(call(["init", "--spec", str(SPEC), str(by_command)])[0], 0)
        self.assertEqual(call(["--spec", str(SPEC), "--init-config", str(by_flag)])[0], 0)
        self.assertEqual(json.loads(by_command.read_text(encoding="utf-8")),
                         json.loads(by_flag.read_text(encoding="utf-8")))
        self.assertTrue(by_command.with_suffix(".checklist.json").is_file())

    def test_init_requires_a_spec(self):
        code, _, stderr = call(["init", str(self.folder / "draft.json")])
        self.assertEqual(code, 2)
        self.assertIn("--spec", stderr)

    def test_validate_command_matches_the_flag_form(self):
        by_command = call(["validate", "--spec", str(SPEC), "--config", str(CONFIG), "-q"])
        by_flag = call(["--spec", str(SPEC), "--config", str(CONFIG), "--validate-config", "-q"])
        self.assertEqual(by_command[0], 0, by_command[2])
        self.assertEqual(by_command, by_flag)

    def test_validate_requires_a_config(self):
        code, _, stderr = call(["validate", "--spec", str(SPEC)])
        self.assertEqual(code, 2)
        self.assertIn("--config", stderr)

    def test_plan_command_matches_dry_run_and_sends_nothing(self):
        plan_a, plan_b = self.folder / "a.json", self.folder / "b.json"
        with no_network():
            code_a, _, err_a = call(["plan", "--spec", str(SPEC), "--config", str(CONFIG), "-q",
                                     "--export-json", str(plan_a)])
            code_b, _, err_b = call(["--spec", str(SPEC), "--config", str(CONFIG), "--dry-run", "-q",
                                     "--export-json", str(plan_b)])
        self.assertEqual((code_a, code_b), (0, 0), err_a + err_b)
        plan = json.loads(plan_a.read_text(encoding="utf-8"))
        self.assertEqual(plan, json.loads(plan_b.read_text(encoding="utf-8")))
        self.assertEqual(plan["requests_sent"], 0)
        self.assertEqual(plan["target"], cli.PLAN_PLACEHOLDER_TARGET)

    def test_plan_rejects_scan_only_options(self):
        code, _, stderr = call(["plan", "--spec", str(SPEC), "--export-sarif", "x.sarif"])
        self.assertEqual(code, 2)
        self.assertIn("unrecognized arguments", stderr)

    def test_demo_only_write_options_are_accepted_but_not_advertised(self):
        code, stdout, stderr = call(["plan", "--spec", str(SPEC), "--config", str(CONFIG), "-q",
                                     "--allow-write-tests"])
        self.assertEqual(code, 0, stderr)
        for parser in (cli.build_argument_parser(), *(cli.build_command_parser(name)
                                                      for name in ("init", "validate", "plan", "scan"))):
            self.assertNotIn("--allow-write-tests", parser.format_help())
            self.assertNotIn("--write-endpoint", parser.format_help())

    def test_each_command_has_its_own_help(self):
        for command in ("init", "validate", "plan", "scan"):
            with self.subTest(command=command):
                code, stdout, _ = call([command, "--help"])
                self.assertEqual(code, 0)
                self.assertIn(f"usage: granttrace {command}", stdout)
                self.assertIn(cli.COMMANDS[command], " ".join(stdout.split()))
        self.assertNotIn("--workers", cli.build_command_parser("plan").format_help())
        self.assertIn("--workers", cli.build_command_parser("scan").format_help())

    def test_unknown_command_is_a_usage_error(self):
        code, _, stderr = call(["sacn", "--spec", str(SPEC)])
        self.assertEqual(code, 2)
        self.assertIn("unrecognized arguments", stderr)


class ConsoleSummaryTests(unittest.TestCase):
    def test_scan_lists_findings_and_what_was_not_tested(self):
        with tempfile.TemporaryDirectory() as folder, mock_target() as target:
            code, stdout, stderr = call(["scan", "--spec", str(SPEC), "--config", str(CONFIG), "--target", target,
                                         "--delay", "0", "-q", "-o", str(Path(folder) / "r.html")])
        self.assertEqual(code, 0, stderr)
        self.assertIn("Confirmed findings (1):", stdout)
        self.assertRegex(stdout, r"  - BOLA +GET /api/users/\{user_id\}/profile")
        self.assertIn("Not tested (2): safety_policy x2", stdout)
        self.assertLess(stdout.index("Confirmed findings"), stdout.index("[OK] HTML report"))

    def test_summary_names_unverified_reads_and_how_to_release_them(self):
        auditor = mock.Mock()
        auditor.results = [
            {"endpoint": "GET /orders/{id}", "check": "BOLA", "verdict": "SKIPPED",
             "evidence": {"reason_category": "safety_policy", "safety_signal": "unverified_read"}},
            {"endpoint": "GET /a\x1b[31m", "check": "BOLA", "verdict": "INCONCLUSIVE",
             "evidence": {"reason_category": "missing_baseline"}},
        ]
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            cli._print_scan_summary(auditor)
        text = stdout.getvalue()
        self.assertIn("Not tested (1): unverified_read x1", text)
        self.assertIn("read_authorizations", text)
        self.assertIn("Needs review (1):", text)
        self.assertIn("(missing_baseline)", text)
        self.assertNotIn("\x1b", text)

    def test_summary_is_silent_when_every_check_is_conclusive_and_secure(self):
        auditor = mock.Mock()
        auditor.results = [{"endpoint": "GET /x", "check": "BOLA", "verdict": "SECURE", "evidence": {}}]
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            cli._print_scan_summary(auditor)
        self.assertEqual(stdout.getvalue(), "")


class PackagingTests(unittest.TestCase):
    def test_only_the_granttrace_package_is_distributed(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('include = ["granttrace*"]', text)
        self.assertIn('granttrace = "granttrace.cli:main"', text)
        self.assertNotRegex(text, r"py-modules|\"core\*\"|mock_server\*")
        for legacy in ("core", "mock_server", "api_sentinel.py"):
            self.assertFalse((ROOT / legacy).exists(), legacy)

    def test_module_entry_point_ignores_a_core_package_in_the_working_directory(self):
        # A Django project often has an app called "core"; GrantTrace must not import it.
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "core").mkdir()
            (Path(folder) / "core" / "__init__.py").write_text("raise ImportError('wrong core')\n", encoding="utf-8")
            environment = dict(os.environ, PYTHONPATH=str(ROOT))
            result = subprocess.run([sys.executable, "-m", "granttrace", "--version"], cwd=folder, env=environment,
                                    capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout.strip(), r"^GrantTrace \d+\.\d+\.\d+$")

    def test_importing_a_submodule_does_not_load_the_command_line(self):
        code = ("import sys, granttrace.scan_safety; print('granttrace.cli' in sys.modules); "
                "import granttrace; print(granttrace.GrantTraceAuditor.__name__)")
        result = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["False", "APISentinelAuditor"])

    def test_unknown_public_name_raises_attribute_error(self):
        import granttrace
        with self.assertRaises(AttributeError):
            granttrace.does_not_exist  # noqa: B018

    def test_python_requirement_and_classifiers_agree(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('requires-python = ">=3.10"', text)
        classified = re.findall(r"Python :: (3\.\d+)\"", text)
        self.assertEqual(classified, ["3.10", "3.11", "3.12", "3.13", "3.14"])


if __name__ == "__main__":
    unittest.main()
