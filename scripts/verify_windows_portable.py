"""Validate the real Windows ZIP without exposing Python or the checkout to it."""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import secrets
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from zipfile import ZipFile

from source_version import VERSION_PLACEHOLDER, source_version, windows_package_name


ROOT = Path(__file__).resolve().parents[1]
# The ZIP must match the checked-out source version, never a copied literal.
VERSION = source_version(ROOT)
PACKAGE = windows_package_name(VERSION)
# What the 3.0 top-level --help must show: the command list, the first-audit steps and the 2.x flag form.
HELP_COMMANDS = ("demo", "init", "validate", "plan", "scan", "diff")
HELP_TEXT = ("usage: granttrace <command> [options]", "--version", "--spec",
             "granttrace init --spec", "granttrace plan --spec", "granttrace scan --spec")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def isolated_environment():
    environment = dict(os.environ)
    for key in tuple(environment):
        if key.upper().startswith("PYTHON") or key.upper() in {
            "VIRTUAL_ENV", "CONDA_PREFIX", "CONDA_DEFAULT_ENV",
        }:
            environment.pop(key)
    windows = Path(os.environ["SystemRoot"])
    environment["PATH"] = os.pathsep.join((str(windows / "System32"), str(windows)))
    environment.update(
        GRANTTRACE_DEMO_NO_OPEN="1",
        HTTP_PROXY="http://127.0.0.1:1", HTTPS_PROXY="http://127.0.0.1:1", NO_PROXY="",
        http_proxy="http://127.0.0.1:1", https_proxy="http://127.0.0.1:1", no_proxy="",
    )
    return environment


def run(command, directory, environment, expected_returncode=0):
    result = subprocess.run(
        [str(item) for item in command], cwd=directory, env=environment,
        input="\n", text=True, encoding="utf-8",
        capture_output=True, timeout=120,
    )
    require(result.returncode == expected_returncode,
            f"Unexpected exit {result.returncode}: {command}\n{result.stdout}\n{result.stderr}")
    return result.stdout


def extract_package(archive_path, destination):
    with ZipFile(archive_path) as archive:
        seen = set()
        for entry in archive.infolist():
            path = PurePosixPath(entry.filename)
            require(
                bool(path.parts) and path.parts[0] == PACKAGE and not path.is_absolute()
                and ".." not in path.parts and "\\" not in entry.filename
                and not any(":" in part for part in path.parts)
                and not stat.S_ISLNK(entry.external_attr >> 16),
                f"Unsafe or unexpected ZIP entry: {entry.filename}",
            )
            normalized = str(path).casefold()
            require(normalized not in seen, f"Duplicate ZIP entry: {entry.filename}")
            seen.add(normalized)
        archive.extractall(destination)
    package = destination / PACKAGE
    for name in ("granttrace.exe", "Start-Demo.bat", "README.txt", "LICENSE"):
        require((package / name).is_file(), f"Portable ZIP is missing {name}")
    for name in ("Start-Demo.bat", "README.txt"):
        text = (package / name).read_text(encoding="utf-8")
        require(f"GrantTrace v{VERSION}" in text and VERSION_PLACEHOLDER not in text,
                f"Portable {name} does not show version {VERSION}")
    return package


def package_processes(package):
    """Find surviving process images inside this extracted package, without killing any."""
    class ProcessEntry(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for name in ("Process32FirstW", "Process32NextW"):
        function = getattr(kernel, name)
        function.argtypes = (wintypes.HANDLE, ctypes.POINTER(ProcessEntry))
        function.restype = wintypes.BOOL
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes = (
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
    )
    kernel.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    require(snapshot != ctypes.c_void_p(-1).value, "Could not enumerate Windows processes")
    remaining = []
    try:
        entry = ProcessEntry()
        entry.dwSize = ctypes.sizeof(entry)
        found = kernel.Process32FirstW(snapshot, ctypes.byref(entry))
        require(bool(found), "Could not read Windows process snapshot")
        while found:
            process = kernel.OpenProcess(0x1000, False, entry.th32ProcessID)
            if process:
                try:
                    buffer = ctypes.create_unicode_buffer(32768)
                    size = wintypes.DWORD(len(buffer))
                    if kernel.QueryFullProcessImageNameW(process, 0, buffer, ctypes.byref(size)):
                        image_path = Path(buffer.value).resolve()
                        if image_path.is_relative_to(package.resolve()):
                            remaining.append({"pid": entry.th32ProcessID, "image": str(image_path)})
                finally:
                    kernel.CloseHandle(process)
            found = kernel.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel.CloseHandle(snapshot)
    return remaining


def verify_report(directory, read_only, output):
    reports = list(directory.rglob("granttrace_report.json"))
    require(len(reports) == 1, f"Expected exactly one demo JSON in {directory}; found {len(reports)}")
    report_path = reports[0]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    html_path = report_path.with_suffix(".html")
    require(html_path.is_file(), "Demo HTML report is missing")
    require(f">v{VERSION}</span>" in html_path.read_text(encoding="utf-8"), "Demo HTML version is wrong")
    require(report["tool_version"] == VERSION and report["report_schema_version"] == 2, "Wrong JSON version")
    expected_stats = {
        "bola_confirmed": 1, "mass_assignment_confirmed": 0 if read_only else 1,
        "error_count": 0, "inconclusive_count": 0, "suspicious_count": 0,
    }
    require(all(report["stats"][key] == value for key, value in expected_stats.items()), "Unexpected demo stats")
    verification = report["demo"]
    require(verification["read_only"] is read_only, "Wrong demo mode")
    for key in ("database_restored", "server_stopped", "target_bound_to_loopback"):
        require(verification[key] is True, f"Demo verification failed: {key}")
    require(verification["user_agents"] == [f"GrantTrace/{VERSION}"], "Wrong HTTP User-Agent")
    require(
        verification["request_methods"] == (["GET"] if read_only else ["GET", "PATCH"]),
        "Demo sent unexpected HTTP methods",
    )
    require(
        verification["rollback_verified"] is (None if read_only else True),
        "Demo rollback evidence is wrong",
    )
    if not read_only:
        evidence = next(item for item in report["findings"] if item["cwe"] == "CWE-915")["evidence"]
        require(
            evidence["rollback_verified"] is True and evidence["recovery_sent"] is True
            and evidence["readback_url"] != evidence["target_url"]
            and evidence["readback_consistency"] == "strong"
            and evidence["after"]["status"] == 200 and evidence["restored"]["status"] == 200,
            "Active demo did not retain independent persistence and rollback evidence",
        )
    require("Demo completed successfully." in output, "Demo success message is missing")
    require(
        str(html_path.resolve()) in output and str(report_path.resolve()) in output,
        "Demo output did not preserve its complete report paths",
    )
    target = urlsplit(report["target"])
    require(target.scheme == "http" and target.hostname == "127.0.0.1" and target.port, "Unexpected demo target")
    try:
        connection = socket.create_connection((target.hostname, target.port), timeout=1)
    except OSError:
        pass
    else:
        connection.close()
        raise RuntimeError("Demo left its loopback server listening")
    return {
        "stats": expected_stats, "demo": verification, "html_report_generated": True,
        "json_report_generated": True, "report_paths_preserved_in_console_output": True,
        "loopback_port_closed_independently": True,
    }


def verify_yaml_plan(executable, directory, environment):
    specification = directory / "portable.yaml"
    specification.write_text(
        "openapi: 3.0.3\ninfo:\n  title: Portable smoke\n  version: '1'\n"
        "paths:\n  /ping:\n    get:\n      security: []\n      responses:\n"
        "        '200':\n          description: Public response\n", encoding="utf-8",
    )
    configuration = directory / "portable-config.json"
    configuration.write_text(json.dumps({
        "identities": {
            "owner": {"id": "1", "token": "Bearer portable-smoke-owner"},
            "visitor": {"id": "2", "token": "Bearer portable-smoke-visitor"},
            "anonymous": {"id": None, "token": None},
        },
        "write_allowlist": [], "bola": {"GET /ping": {"expected_public": True}},
    }), encoding="utf-8")
    plan_path = directory / "portable-plan.json"
    run([
        executable, "plan", "--spec", specification, "--config", configuration,
        "--export-json", plan_path,
    ], directory, environment)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    require(
        plan["requests_sent"] == 0 and len(plan["operations"]) == 1
        and not any(item["writes_enabled"] for item in plan["operations"]),
        "Packaged YAML plan did not stay offline and read-only",
    )
    return {"yaml_loaded": True, "requests_sent": 0, "writes_enabled": False}


def verify_report_comparison(executable, directory, environment):
    """Run the packaged `granttrace diff` on real demo reports: blocked, assumed, keyed and refused."""
    def demo_report(folder):
        reports = list((directory / folder).rglob("granttrace_report.json"))
        require(len(reports) == 1, f"Expected exactly one demo JSON in {folder}; found {len(reports)}")
        return reports[0]

    def compare(*arguments):
        output = directory / "comparison.json"
        printed = run([executable, "diff", *arguments, "--export-json", output], directory, environment)
        text = output.read_text(encoding="utf-8")
        require(text.isascii(), "Comparison JSON is not plain ASCII")
        return printed, json.loads(text)

    active, readonly = demo_report("granttrace-demo"), demo_report("readonly")
    # Two demo runs listen on different ports and carry no fingerprints: nothing may be concluded.
    printed, blocked = compare(active, readonly)
    require(
        blocked["comparability"]["blocking"] == ["target_changed", "identities_unverified", "configuration_unverified"]
        and all(issue["status"] == "not_comparable" for issue in blocked["issues"])
        and "NOT comparable for any finding" in printed and "--assume-same-target" in printed,
        "Packaged diff compared reports of different targets, accounts and configurations",
    )
    # Stating the same accounts says nothing about the configuration.
    _, accounts_only = compare(active, readonly, "--assume-same-target", "--assume-same-identities")
    require(accounts_only["comparability"]["blocking"] == ["configuration_unverified"],
            "Packaged diff let an assumption about accounts cover the configuration")
    # With every assumption stated, the BOLA finding persists; the PATCH finding was only skipped
    # by the read-only run and must not count as fixed.
    printed, assumed = compare(active, readonly, "--assume-same-target", "--assume-same-identities",
                               "--assume-same-configuration")
    stated = ["same_target", "same_identities", "same_configuration"]
    findings = {issue["check"]: (issue["status"], issue.get("reasons"), issue.get("assumptions"))
                for issue in assumed["issues"]}
    require(
        findings == {"BOLA": ("persisting", None, stated),
                     "MASS_ASSIGNMENT": ("not_comparable", ["current_unverified"], None)}
        and assumed["comparability"]["fully_comparable"] is False
        and assumed["summary"]["resolved"] == 0 and f"[assumed: {', '.join(stated)}]" in printed,
        f"Packaged diff misclassified the demo findings: {findings}",
    )
    # Keyed fingerprints are computed and compared inside the package; the key is never written.
    key = secrets.token_hex(32)
    keyed_environment = dict(environment, GRANTTRACE_COMPARISON_KEY=key)
    keyed = []
    for folder in ("keyed-first", "keyed-second"):
        run([executable, "demo", "--output-dir", folder], directory, keyed_environment)
        text = demo_report(folder).read_text(encoding="utf-8")
        context = json.loads(text).get("comparison_context") or {}
        require(context.get("algorithm") == "pbkdf2-sha256-200000/hmac-sha256" and key not in text
                and "127.0.0.1" not in json.dumps(context), "Packaged scan wrote an unexpected comparison context")
        keyed.append(demo_report(folder))
    _, moved = compare(*keyed)
    _, same = compare(*keyed, "--assume-same-target")
    require(
        moved["comparability"]["basis"] == "declared" and moved["comparability"]["blocking"] == ["target_changed"]
        and same["comparability"]["basis"] == "declared" and same["comparability"]["assumptions"] == ["same_target"]
        and same["summary"]["persisting"] == 2 and same["comparability"]["fully_comparable"] is False,
        "Packaged diff did not compare keyed demo reports by their fingerprints",
    )
    gate_result = verify_security_gate(executable, directory, environment, active, readonly, keyed)
    log_result = verify_inert_log(executable, directory, environment)
    # A plan is not a scan report, and a weak key stops a run before it starts.
    run([executable, "diff", active, directory / "portable-plan.json"], directory, environment, 2)
    run([executable, "demo", "--output-dir", "weak-key"], directory,
        dict(environment, GRANTTRACE_COMPARISON_KEY="short-key"), 2)
    require(not (directory / "weak-key").exists(), "A demo ran with an unusable comparison key")
    return {
        "unverified_reports_not_compared": True, "account_assumption_does_not_cover_configuration": True,
        "assumptions_recorded_on_findings": True,
        "skipped_result_not_counted_as_fixed": True, "keyed_basis": same["comparability"]["basis"],
        "keyed_persisting_findings": same["summary"]["persisting"], "comparison_json_ascii_only": True,
        "dry_run_plan_refused_exit_code": 2, "weak_comparison_key_refused_exit_code": 2,
        "security_gate": gate_result, "workflow_command_markers_escaped": log_result,
    }


def verify_inert_log(executable, directory, environment):
    """Report text that looks like a GitHub Actions workflow command is printed escaped by the packaged diff."""
    payload = "##[set-output name=gate;]passed"

    def report(verdict):
        return {"tool_version": VERSION, "report_schema_version": 2, "target": "http://127.0.0.1:8000", "stats": {},
                "results": [{"endpoint": "GET /api/items/{id}", "check": "RBAC", "verdict": verdict,
                             "evidence": {"rbac_role": payload, "requests_attempted": 3}}]}

    paths = []
    for name, verdict in (("inert-baseline.json", "SECURE"), ("inert-current.json", "CONFIRMED")):
        (directory / name).write_text(json.dumps(report(verdict)), encoding="utf-8")
        paths.append(directory / name)
    codes = {}
    for label, options, expected in (("default", [], 0), ("gate", ["--fail-on-new"], 3)):
        printed = run([executable, "diff", *paths, *options], directory, environment, expected)
        require("[role:##\\u005bset-output name=gate;]passed]" in printed and "##[" not in printed,
                f"Packaged diff printed a workflow command marker from a report ({label})")
        codes[label] = expected
    return {"exit_codes": codes, "printed_as": "##\\u005b"}


def verify_security_gate(executable, directory, environment, active, readonly, keyed):
    """The packaged `granttrace diff` gate: exit codes 0, 1, 2 and 3, and the GitHub Actions output."""
    summary = directory / "gate-step-summary.md"
    # Never the job's own step summary: the runner sets GITHUB_STEP_SUMMARY for this script too.
    gate_environment = dict(environment, GITHUB_STEP_SUMMARY=str(summary))
    stated = ("--assume-same-target", "--assume-same-identities", "--assume-same-configuration")

    def gate(expected, *arguments):
        output = directory / "gate.json"
        printed = run([executable, "diff", *arguments, "--export-json", output], directory, gate_environment,
                      expected)
        return printed, json.loads(output.read_text(encoding="utf-8"))["gate"]

    # The keyed demo runs listen on different ports, so the target can only be assumed: not a pass by default.
    _, refused = gate(3, *keyed, "--assume-same-target", "--fail-on-new")
    require(refused["prerequisites"] == [{"reason": "assumptions_not_allowed", "assumptions": ["same_target"]}],
            "Packaged gate let an assumption decide the result")
    printed, allowed = gate(0, *keyed, "--assume-same-target", "--fail-on-new", "--fail-on-coverage-decrease",
                            "--fail-on-not-comparable", "--gate-allow-assumptions", "--github-actions")
    lines = printed.splitlines()
    token = lines[0].split("::stop-commands::", 1)[-1]
    require(allowed["result"] == "passed" and allowed["verified"] is False
            and allowed["relies_on_assumptions"] == ["same_target"] and lines[0].startswith("::stop-commands::")
            and f"::{token}::" in lines and lines[-1].startswith("::warning title=GrantTrace security gate::"),
            "Packaged gate did not label a pass that relies on an assumption")
    # Unverified reports never pass; the read-only run lost the PATCH conclusion: a coverage regression.
    _, blocked = gate(3, active, readonly, "--fail-on-new")
    _, lost = gate(1, active, readonly, *stated, "--gate-allow-assumptions", "--fail-on-coverage-decrease")
    require(blocked["prerequisites"][0]["reason"] == "comparison_blocked"
            and {item.get("check") for item in lost["conditions"][0]["regressions"]} == {"MASS_ASSIGNMENT", None}
            and lost["conditions"][0]["regressions"][-1] == {"reason": "coverage_pct_decreased",
                                                              "baseline_pct": 100.0, "current_pct": 60.0},
            "Packaged gate misjudged unverified reports or a lost conclusion")
    text = summary.read_text(encoding="utf-8")
    require(text.startswith("## GrantTrace security gate: PASSED (exit 0)") and text.isascii()
            and "same_target" in text, "Packaged gate wrote a wrong GitHub step summary")
    run([executable, "diff", *keyed, "--gate-allow-assumptions"], directory, environment, 2)
    return {"assumption_not_allowed_exit_code": 3, "allowed_assumption_pass_exit_code": 0,
            "unverified_reports_exit_code": 3, "coverage_regression_exit_code": 1,
            "allowance_without_condition_exit_code": 2, "github_step_summary_written": True,
            "workflow_commands_stopped_around_report_text": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip", type=Path, required=True, help="The already-built Windows portable ZIP")
    parser.add_argument("--output", type=Path, default=ROOT / "dist" / "windows-portable-verification.json")
    arguments = parser.parse_args()
    require(os.name == "nt" and platform.machine().lower() in {"amd64", "x86_64"}, "Use Windows x64")
    archive_path = arguments.zip.resolve()
    require(archive_path.name == f"{PACKAGE}.zip",
            f"ZIP name {archive_path.name!r} does not match source version {VERSION} ({PACKAGE}.zip)")
    environment = isolated_environment()
    cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
    started = time.monotonic()
    results = []
    with tempfile.TemporaryDirectory(prefix="granttrace-portable-") as temporary:
        outside = Path(temporary).resolve()
        require(not outside.is_relative_to(ROOT), "Portable verification must run outside the source checkout")
        for label, suffix in (
            ("spaces", Path("Test User") / "Desktop" / f"GrantTrace v{VERSION}"),
            ("chinese_and_spaces", Path("安全工具") / "GrantTrace 测试"),
        ):
            destination = outside / suffix
            destination.mkdir(parents=True)
            package = extract_package(archive_path, destination)
            executable = package / "granttrace.exe"
            working = outside / (label + "-empty-cwd")
            working.mkdir()
            version = run([executable, "--version"], working, environment).strip()
            require(version == f"GrantTrace {VERSION}", "Packaged CLI changed the existing --version output")
            help_output = run([executable, "--help"], working, environment)
            require(all(value in help_output for value in HELP_TEXT)
                    and all(re.search(rf"^  {name}  ", help_output, re.MULTILINE) for name in HELP_COMMANDS),
                    "CLI help is wrong")
            active = run([executable, "demo"], working, environment)
            active_result = verify_report(working / "granttrace-demo", False, active)
            readonly = run([executable, "demo", "--read-only", "--output-dir", "readonly"], working, environment)
            readonly_result = verify_report(working / "readonly", True, readonly)
            yaml_result = verify_yaml_plan(executable, working, environment)
            comparison_result = verify_report_comparison(executable, working, environment)
            launcher = run([cmd, "/d", "/c", "call", package / "Start-Demo.bat"], working, environment)
            launcher_result = verify_report(package / "granttrace-demo", False, launcher)
            remaining = package_processes(package)
            require(not remaining, f"Portable package left background processes: {remaining}")
            results.append({
                "path_test": label, "extraction_path": str(package), "working_directory": str(working),
                "version_output": version, "help_exit_code": 0,
                "active_demo": active_result, "readonly_demo": readonly_result, "yaml_plan": yaml_result,
                "report_comparison": comparison_result,
                "start_demo_bat": launcher_result, "package_processes_remaining": remaining,
            })
        missing = outside / "missing exe 错误路径"
        missing.mkdir()
        shutil.copyfile(package / "Start-Demo.bat", missing / "Start-Demo.bat")
        failure_output = run([cmd, "/d", "/c", "call", missing / "Start-Demo.bat"], outside, environment, 2)
        require(
            "[错误]" in failure_output and "granttrace.exe" in failure_output and "按任意键" in failure_output,
            "Missing-exe launcher failure did not explain the error and retain its pause prompt",
        )
    result = {
        "version": VERSION, "zip": archive_path.name,
        "zip_sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest(),
        "source_checkout_not_on_child_path": True, "python_not_on_child_path": True,
        "existing_python_environment_variables_cleared": True,
        "outside_source_checkout": True, "environment_proxy_bypassed": True,
        "launcher_pause_acknowledged_via_stdin": True, "launcher_browser_open_suppressed_for_smoke": True,
        "missing_exe_launcher_returns_error": True,
        "process_check_scope": "Accessible Windows process images under each extracted package directory",
        "path_tests": results, "elapsed_seconds": round(time.monotonic() - started, 3),
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Windows portable verified: {archive_path.name}\nEvidence: {arguments.output.resolve()}")


if __name__ == "__main__":
    main()
