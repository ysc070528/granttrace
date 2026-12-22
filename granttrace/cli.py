# -*- coding: utf-8 -*-
"""Command-line entry point for GrantTrace."""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from pathlib import Path
from typing import Any, Collection, Dict, FrozenSet, Optional, Sequence, Tuple, Union

from granttrace import __version__
from granttrace.auditor import APISentinelAuditor
from granttrace.config_scaffold import config_needs_input, write_config_scaffold
from granttrace.config_validator import ConfigIssue, ConfigValidator
from granttrace.env_refs import EnvironmentReferenceError, expand_identity_references, identity_references
from granttrace.evidence import (
    PROPERTY_EVIDENCE_LOCK, redact_credentials, safe_diagnostic_value, sanitize_log_text, sanitize_property_record,
    sanitize_text, sanitize_url,
)
from granttrace.models import parse_operation_key, unique_json_loads
from granttrace.onboarding import (
    builtin_identities_warning, display_path, init_guidance, missing_identities_refusal, plan_guidance,
    validation_failure_guidance, validation_guidance,
)
from granttrace.parser import OpenAPIParser
from granttrace.remote_refs import InvalidRemoteRefHostError, RemoteRefConfig, normalize_remote_ref_host
from granttrace.report_diff import (
    ComparisonKeyError, build_comparison_context, comparison_key_from_environment, specification_security_schemes,
)
from granttrace.reporter import SecurityReportGenerator
from granttrace.reproduction import build_reproduction_templates
from granttrace.sarif import SarifReportGenerator
from granttrace.scan_safety import (
    is_loopback_target,
    target_path_action_segments,
    target_path_authorization_matches,
    target_path_warnings,
)


BANNER = rf"""
 ###  ## #   ###  #  #  ##### ##### ## #   ###   ###  ####
 #    #  #  #  #  ## #    #     #   #  #  #  #  #     #
 # ## ##    ####  # ##    #     #   ##    ####  #     ###
 #  # # #   #  #  #  #    #     #   # #   #  #  #     #
 ###  #  #  #  #  #  #    #     #   #  #  #  #   ###  ####
             safety-first API authorization auditing  v{__version__}
"""


# Commands, in the order a first audit uses them. ``demo`` and ``diff`` have their own parsers.
COMMANDS: Dict[str, str] = {
    "demo": "Run the built-in demo against a disposable local API (no spec, config or credentials)",
    "init": "Draft a configuration and review checklist from a specification (offline)",
    "validate": "Check a configuration against the specification (offline)",
    "plan": "Show the request plan without sending anything (offline)",
    "scan": "Run the read-only scan against an authorized test target",
    "diff": "Compare two JSON reports offline, with an optional CI regression gate",
}
# The plan of a run without --target is computed for this loopback placeholder; nothing is sent.
PLAN_PLACEHOLDER_TARGET = "http://127.0.0.1:8080"

_ALL = frozenset({"legacy", "init", "validate", "plan", "scan"})
_RUN = frozenset({"legacy", "plan", "scan"})
_SCAN = frozenset({"legacy", "scan"})


def _command_list() -> str:
    width = max(len(name) for name in COMMANDS)
    return "\n".join(f"  {name.ljust(width)}  {text}" for name, text in COMMANDS.items())


def _add_arguments(parser: argparse.ArgumentParser, command: str) -> None:
    """Register the options ``command`` takes; ``legacy`` is the 2.x flag form and takes them all."""

    def add(commands: Collection[str], *flags: str, **kwargs: Any) -> None:
        if command in commands:
            parser.add_argument(*flags, **kwargs)

    spec_required = command in {"init", "plan", "scan"}
    add(_ALL, "--spec", "-s", default=None, required=spec_required,
        help="OpenAPI/Swagger JSON or YAML" + ("" if spec_required or command == "validate"
                                               else " (default: openapi.json)"))
    if command == "init":
        parser.add_argument("init_config", metavar="CONFIG.json",
                            help="Where to write the draft configuration; its checklist is written beside it. "
                                 "Existing files are never overwritten")
    add({"legacy"}, "--init-config", metavar="CONFIG.json", default=None,
        help="Create an incomplete offline config and companion checklist from --spec; never overwrite files")
    add({"legacy", "validate", "plan", "scan"}, "--config", "-c", default=None, required=command == "validate",
        help="Identity, parameter and policy JSON config; its identities are required to scan a non-loopback target")
    target_help = {
        "scan": "Base URL of the authorized test API (required)",
        "plan": "Base URL the plan is computed for (nothing is sent; default: a loopback placeholder)",
        "validate": "Also check the target URL's own path (nothing is sent)",
        "legacy": "Base URL of the authorized test API; required for a scan",
    }
    add({"legacy", "validate", "plan", "scan"}, "--target", "-t", default=None, required=command == "scan",
        help=target_help.get(command))
    add(_SCAN, "--workers", "-w", type=int, default=4, help="Concurrent read-only checks (default: 4)")
    add(_SCAN, "--delay", "-d", type=float, default=0.05,
        help="Global minimum delay between requests in seconds (default: 0.05)")
    add(_SCAN, "--timeout", type=float, default=6.0, help="Per-request timeout in seconds (default: 6)")
    add(_SCAN, "--max-response-bytes", type=int, default=1024 * 1024,
        help="Maximum response bytes retained per request")
    add(_SCAN, "--output", "-o", default="granttrace_report.html",
        help="HTML report path (default: granttrace_report.html)")
    add(_SCAN, "--report-lang", choices=("en", "zh-CN"), default="en",
        help="HTML report language: en (default) or zh-CN")
    add(_RUN, "--export-json", default=None,
        help="Write the plan as JSON" if command == "plan" else "Optional machine-readable JSON report")
    add(_SCAN, "--export-sarif", default=None,
        help="Optional SARIF 2.1.0 report containing confirmed vulnerabilities only")
    add(_ALL, "--quiet", "-q", action="store_true", default=False, help="Suppress the startup ASCII banner")
    add(_SCAN, "--insecure", "-k", action="store_true", default=False,
        help="Disable TLS certificate verification for an isolated test environment")
    add(_SCAN, "--trust-env-proxy", action="store_true", default=False,
        help=("Allow audit requests to use ambient HTTP_PROXY/HTTPS_PROXY environment variables "
              "(disabled by default so credentials are not forwarded to environment proxies)"))
    add(_RUN, "--allow-http", action="store_true", help="Allow clear-text HTTP to non-loopback targets")
    # Active mass-assignment checks only run in the built-in demo; against --target they stop before any
    # write. The options stay accepted for compatibility but are not advertised.
    add(_RUN, "--allow-write-tests", action="store_true", help=argparse.SUPPRESS)
    add({"legacy", "validate", "plan", "scan"}, "--allow-action-target-path", nargs="?", const=True, default=False,
        metavar="TARGET_PATH",
        help=("Authorize a --target whose own path names a state-changing action in any segment (for example "
              "/admin/impersonate or /admin/reset/api/v1). Every request is sent below that path, so it is refused "
              "by default. Give the exact target path (recommended); without a value the configured target's path "
              "is authorized. Operation paths and every other request check still apply"))
    add(_RUN, "--authorize-unverified-reads", action="store_true",
        help=("Explicitly authorize every documented GET/HEAD operation without consistent read evidence (UNKNOWN). "
              "Each one is listed in the plan and the report as operator_blanket. Prefer read_authorizations in "
              "the configuration for named operations; declared read-only POSTs need read_authorizations"))
    add(_RUN, "--write-endpoint", action="append", default=[], metavar="'PATCH /path'", help=argparse.SUPPRESS)
    add(_SCAN, "--include-sensitive-evidence", action="store_true",
        help="Keep sensitive response evidence (business and personal data, query values) in the HTML and "
             "JSON reports; the scanner's own credentials stay redacted. Store such reports access-controlled")
    add(_SCAN, "--fail-on-vuln", action="store_true", help="Exit 1 when a vulnerability is confirmed")
    add(_SCAN, "--fail-on-error", action="store_true",
        help=("Exit 2 on errors, inconclusive results, or no conclusive checks "
              "(exit 2 takes precedence over --fail-on-vuln exit 1)"))
    add({"legacy", "validate", "plan", "scan"}, "--allow-remote-refs", action="store_true", default=False,
        help="Explicitly allow fetching external OpenAPI $ref documents via HTTPS")
    add({"legacy", "validate", "plan", "scan"}, "--remote-ref-host", action="append", default=[], metavar="HOST",
        help="Authorize a specific exact remote hostname for $ref resolution; repeat as needed")
    add({"legacy"}, "--dry-run", action="store_true",
        help="Print/export a local-only plan without sending any target requests (same as 'granttrace plan')")
    add(_SCAN, "--min-coverage", type=float, default=0.0, metavar="PERCENT",
        help="Require this percentage of endpoints to have conclusive results; exit 2 otherwise")
    add(_SCAN, "--fail-on-suspicious", action="store_true", help="Exit 2 if any result remains suspicious")
    add({"legacy"}, "--validate-config", action="store_true",
        help="Validate configuration syntax and semantics offline (same as 'granttrace validate')")
    add({"legacy"}, "--version", "-v", action="version", version=f"GrantTrace {__version__}",
        help="Show program version and exit")


def build_argument_parser() -> argparse.ArgumentParser:
    """The top-level parser: lists the commands and accepts the 2.x flag form (a scan by default)."""
    parser = argparse.ArgumentParser(
        prog="granttrace",
        usage="granttrace <command> [options]\n       granttrace --version",
        allow_abbrev=False,
        description=("Evidence-driven, read-only authorization testing for OpenAPI APIs: compares what "
                     "Owner, Visitor and Anonymous identities receive (BOLA/IDOR, broken authentication, "
                     "BFLA and property-level checks).\n\nCommands:\n" + _command_list() +
                     "\n\nRun 'granttrace <command> --help' for the options of one command."),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("A first audit of your own API (steps 1-3 send nothing):\n"
                "  1. granttrace init --spec API.yaml config.local.json\n"
                "     Fill in the configuration and work through its checklist.\n"
                "  2. granttrace validate --spec API.yaml --config config.local.json\n"
                "  3. granttrace plan --spec API.yaml --config config.local.json\n"
                "  4. granttrace scan --spec API.yaml --config config.local.json --target URL\n"
                "A scan of a non-loopback target is refused unless the configuration defines identities.\n"
                "Compare two scans, for example in CI: granttrace diff BASELINE.json CURRENT.json --fail-on-new\n\n"
                "The options above are those of the GrantTrace 2.x flag form (granttrace --spec ...\n"
                "--target ..., --init-config, --validate-config, --dry-run), which is still accepted."),
    )
    _add_arguments(parser, "legacy")
    return parser


def build_command_parser(command: str) -> argparse.ArgumentParser:
    """The parser of one of the init, validate, plan and scan commands."""
    if command not in {"init", "validate", "plan", "scan"}:
        raise ValueError(f"No such command: {command}")
    parser = argparse.ArgumentParser(prog=f"granttrace {command}", allow_abbrev=False,
                                     description=COMMANDS[command])
    _add_arguments(parser, command)
    return parser


def parse_arguments(argv: Sequence[str]) -> argparse.Namespace:
    """Parse a command (init, validate, plan, scan) or the 2.x flag form into one namespace."""
    if argv and argv[0] in {"init", "validate", "plan", "scan"}:
        command = argv[0]
        parsed = build_command_parser(command).parse_args(list(argv[1:]))
        args = build_argument_parser().parse_args([])
        for name, value in vars(parsed).items():
            setattr(args, name, value)
        args.validate_config = command == "validate"
        args.dry_run = command == "plan"
        if command != "init":
            args.init_config = None
        args.command = command
        return args
    args = build_argument_parser().parse_args(list(argv))
    args.command = None
    return args


def _reject_constant(val: str) -> None:
    raise ValueError(f"Non-standard JSON number not allowed: {val}")


_MISSING_FILE_GUIDANCE = (
    "For the built-in local demo, run 'granttrace demo'. "
    "For your own API, select a local OpenAPI file and create a draft with "
    "'granttrace init --spec <openapi-file> config.local.json'."
)


def _print_onboarding(lines: Sequence[str]) -> None:
    for line in lines:
        print(line, file=sys.stderr)


def _onboarding_private_values(config: Any) -> tuple[str, ...]:
    """Collect local privacy values for output only, including malformed branches.

    Never pass these values or configuration objects into the onboarding helper.
    The existing evidence sanitizer handles schemes, cookies and encoded echoes.
    """
    if not isinstance(config, dict):
        pending = [config]
    else:
        pending = [config.get("parameter_values")]
        identities = config.get("identities")
        if isinstance(identities, dict):
            for identity in identities.values():
                if isinstance(identity, dict):
                    pending.extend(identity.get(key) for key in ("id", "token", "headers", "parameters"))
                else:
                    pending.append(identity)
        else:
            pending.append(identities)
        readbacks = config.get("readbacks")
        if isinstance(readbacks, dict):
            for readback in readbacks.values():
                if isinstance(readback, dict):
                    pending.extend(readback.get(key) for key in ("parameters", "parameter_values", "baseline_payload"))
                else:
                    pending.append(readback)
        else:
            pending.append(readbacks)
    values = set()
    seen = set()
    while pending:
        item = pending.pop()
        if isinstance(item, (dict, list)):
            if id(item) in seen:
                continue
            seen.add(id(item))
            pending.extend(item.values() if isinstance(item, dict) else item)
        elif isinstance(item, str) and item:
            values.add(item)
            # Diagnostics may quote, escape or truncate a private string before
            # output. Include the existing formatter's exact representation so
            # a prefix cannot bypass full-value substitution at this boundary.
            values.add(safe_diagnostic_value(item))
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            values.add(str(item))
    return tuple(values)


def _next_path(path: Optional[str], private_values: Sequence[str] = ()) -> Optional[str]:
    if path is None:
        return None
    if sanitize_text(path, secret_values=private_values) != path:
        return "<PATH_REQUIRING_MANUAL_INPUT>"
    if any(not character.isprintable() for character in path):
        return "<PATH_WITH_CONTROL_CHARACTERS>"
    return path


def _format_private_issue(issue: ConfigIssue, private_values: Sequence[str]) -> str:
    # Keep trusted diagnostic labels readable even when a private value is a
    # single character. Only the formatted field contents are untrusted.
    prefixes = ("  - Path: ", "  [WARN] ", "    Reason:   ", "    Expected: ",
                "    Actual:   ", "    Tip:      ")
    lines = []
    for line in issue.format().split("\n"):
        prefix = next((value for value in prefixes if line.startswith(value)), "")
        contents = line[len(prefix):]
        lines.append(prefix + display_path(sanitize_text(contents, secret_values=private_values)))
    return "\n".join(lines)


def _print_issues(issues: Sequence[ConfigIssue], private_values: Sequence[str]) -> None:
    for issue in issues:
        print(_format_private_issue(issue, private_values), file=sys.stderr)


def _print_validation_failure(
    spec_path: Optional[str], config_path: Optional[str], errors: int = 1, warnings: int = 0,
    private_values: Sequence[str] = (),
) -> None:
    _print_onboarding(validation_failure_guidance(
        _next_path(spec_path, private_values), _next_path(config_path, private_values), errors, warnings,
    ))


def _load_spec(path: str) -> Dict[str, Any]:
    """Use the scanner's local JSON/YAML loader for both preflight modes."""
    try:
        return OpenAPIParser(path).raw_spec
    except FileNotFoundError as exc:
        raise ValueError(f"Cannot load specification '{path}': {exc}. {_MISSING_FILE_GUIDANCE}") from exc
    except Exception as exc:
        raise ValueError(f"Cannot load specification '{path}': {exc}") from exc


def _read_configuration(path: Path) -> Any:
    """Parse a configuration file. A byte order mark is allowed, a repeated key is not."""
    with path.open("r", encoding="utf-8-sig") as handle:
        text = handle.read()
    try:
        return unique_json_loads(text, parse_constant=_reject_constant)
    except RecursionError as exc:
        raise ValueError("the JSON is nested too deeply") from exc


def _reject_incomplete_draft(config: Any) -> None:
    if config_needs_input(config):
        raise ValueError(
            "Configuration draft needs user input. Complete the companion checklist, replace all "
            "__GRANTTRACE_INPUT__: placeholders, and remove _granttrace_draft after reviewing identities, "
            "resources, authorization policy, and any write/readback mappings. No requests were sent."
        )


def run_config_validation(config_path_str: str, spec_path: Optional[str] = None, remote_ref_config: Optional[RemoteRefConfig] = None) -> int:
    config_file = Path(config_path_str)
    safe_path_str = display_path(config_path_str)
    if not config_file.is_file():
        print(f"[ERROR] Configuration file does not exist: {safe_path_str}", file=sys.stderr)
        print("[NEXT] " + _MISSING_FILE_GUIDANCE, file=sys.stderr)
        _print_validation_failure(spec_path, config_path_str)
        return 2
    try:
        raw_data = _read_configuration(config_file)
    except UnicodeDecodeError as exc:
        safe_err = display_path(str(exc))
        print(f"[ERROR] Configuration file must be valid UTF-8: {safe_err}", file=sys.stderr)
        _print_validation_failure(spec_path, config_path_str)
        return 2
    except (json.JSONDecodeError, ValueError) as exc:
        safe_err = display_path(str(exc))
        print(f"[ERROR] Failed to parse JSON configuration '{safe_path_str}': {safe_err}", file=sys.stderr)
        _print_validation_failure(spec_path, config_path_str)
        return 2
    except OSError as exc:
        safe_err = display_path(str(exc))
        print(f"[ERROR] Cannot read configuration file '{safe_path_str}': {safe_err}", file=sys.stderr)
        _print_validation_failure(spec_path, config_path_str)
        return 2
    except Exception as exc:
        safe_err = display_path(f"{type(exc).__name__}: {exc}")
        print(f"[ERROR] Unexpected error inspecting configuration: {safe_err}", file=sys.stderr)
        _print_validation_failure(spec_path, config_path_str)
        return 2

    private_values = _onboarding_private_values(raw_data)
    safe_path_str = display_path(sanitize_text(config_path_str, secret_values=private_values))
    try:
        _reject_incomplete_draft(raw_data)
        if isinstance(raw_data, dict):
            raw_data = _expand_environment(raw_data)
    except ValueError as exc:
        print("[ERROR] " + display_path(str(exc)) if isinstance(exc, EnvironmentReferenceError) else
              "[ERROR] " + str(exc), file=sys.stderr)
        _print_validation_failure(spec_path, config_path_str, private_values=private_values)
        return 2
    private_values = _onboarding_private_values(raw_data)

    # Config-only validation remains available without a default specification.
    # An explicitly selected specification must load successfully.
    selected_spec = spec_path if spec_path is not None else (
        "openapi.json" if Path("openapi.json").is_file() else None
    )
    try:
        raw_spec = _load_spec(selected_spec) if selected_spec is not None else None
    except ValueError as exc:
        print("[ERROR] " + display_path(sanitize_text(str(exc), secret_values=private_values)), file=sys.stderr)
        _print_validation_failure(selected_spec, config_path_str, private_values=private_values)
        return 2

    result = ConfigValidator.validate(raw_data, raw_spec=raw_spec, spec_path=selected_spec, remote_ref_config=remote_ref_config, offline=True)
    if not result.is_valid:
        error_word = "error" if result.summary.errors_count == 1 else "errors"
        print(
            f"[ERROR] Configuration validation failed for '{safe_path_str}' "
            f"({result.summary.errors_count} {error_word} found):",
            file=sys.stderr,
        )
        _print_issues(result.errors, private_values)
        if result.warnings:
            print(f"[WARN] In addition, {result.summary.warnings_count} warning(s) observed:", file=sys.stderr)
            _print_issues(result.warnings, private_values)
        _print_validation_failure(selected_spec, config_path_str, result.summary.errors_count,
                                  result.summary.warnings_count, private_values)
        return 2

    print(f"[OK] Configuration is valid: {safe_path_str}")
    print(f"     - Identities:        {result.summary.identities_count} configured (owner, visitor, anonymous)")
    print(f"     - Write allowlist:   {result.summary.allowlisted_endpoints} endpoint(s)")
    print(f"     - Readbacks:         {result.summary.readbacks_count} mapped endpoint(s)")
    print(f"     - Parameter values:  {result.summary.parameter_endpoints} endpoint(s)")
    print(f"     - BOLA policies:     {result.summary.bola_policies_count} operation(s)")
    if result.warnings:
        for warning in result.warnings:
            print(_format_private_issue(warning, private_values), file=sys.stderr)
    _print_onboarding(validation_guidance(
        _next_path(selected_spec, private_values), _next_path(config_path_str, private_values) or "<CONFIG_FILE>",
        result.summary,
    ))
    return 0


def _load_config(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return {}
    config_path = Path(path)
    if not config_path.is_file():
        raise ValueError(f"configuration file does not exist: {path}. {_MISSING_FILE_GUIDANCE}")
    try:
        config = _read_configuration(config_path)
    except UnicodeDecodeError as exc:
        raise ValueError(f"configuration file must be valid UTF-8: {exc}") from exc
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read configuration '{path}': {exc}") from exc
    if not isinstance(config, dict):
        raise ValueError("configuration root must be a JSON object")
    _reject_incomplete_draft(config)
    return _expand_environment(config)


def _expand_environment(config: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve ``${NAME}`` credentials under identities; say which variables were read, never their values."""
    names = sorted({name for _, name in identity_references(config)})
    expanded = expand_identity_references(config)
    if names:
        print("[INFO] Identity credentials read from environment variables: " + ", ".join(names), file=sys.stderr)
    return expanded


def _ensure_parent(path: str) -> None:
    parent = Path(path).expanduser().resolve().parent
    parent.mkdir(parents=True, exist_ok=True)


def _paths_alias(left: Path, right: Path) -> bool:
    return left == right or (left.exists() and right.exists() and left.samefile(right))


def _validate_report_paths(args: argparse.Namespace, source_files: Sequence[Path] = ()) -> None:
    """Reject aliases before a scan, directory creation, or output truncation."""
    if args.init_config is not None or args.validate_config:
        return
    outputs = []
    if not args.dry_run:
        outputs.append(("--output", args.output))
    if args.export_json is not None:
        outputs.append(("--export-json", args.export_json))
    if args.export_sarif is not None:
        outputs.append(("--export-sarif", args.export_sarif))
    resolved: list[Path] = []
    normalized: list[tuple[str, str]] = []
    inputs = [Path(args.spec if args.spec is not None else "openapi.json").expanduser().resolve()]
    inputs.extend(source_files)
    if args.config is not None:
        # Match _load_config's literal Path semantics; the spec loader expands ~.
        inputs.append(Path(args.config).resolve())
    for option, path in outputs:
        if not path.strip() or any(ord(char) < 32 or ord(char) == 127 for char in path):
            raise ValueError(f"{option} requires a non-empty output path without control characters")
        output = Path(path).expanduser().resolve()
        if any(_paths_alias(output, other) for other in resolved):
            raise ValueError("HTML, JSON and SARIF outputs must use separate paths")
        if any(_paths_alias(output, other) for other in inputs):
            raise ValueError(f"{option} must use a separate path from spec/config inputs")
        resolved.append(output)
        normalized.append((option[2:].replace("-", "_"), str(output)))
    # Writers must open the exact paths checked above, including ~/ outputs.
    for attribute, path in normalized:
        setattr(args, attribute, path)


def _published_secrets(auditor: Optional[APISentinelAuditor]) -> FrozenSet[str]:
    """Secrets to redact from an error message, if the auditor was created."""
    return auditor.secret_values() if auditor is not None else frozenset()


def main(argv: Optional[Sequence[str]] = None) -> int:
    selected = list(sys.argv[1:] if argv is None else argv)
    if selected and selected[0] == "demo":
        from granttrace.demo import demo_main
        return demo_main(selected[1:])
    if selected and selected[0] == "diff":
        from granttrace.report_diff import diff_main
        return diff_main(selected[1:])
    args = parse_arguments(selected)
    exit_code = _check_cli_arguments(args)
    if exit_code is not None:
        return exit_code
    if args.target is None and args.dry_run:
        args.target = PLAN_PLACEHOLDER_TARGET

    remote_ref_config = (
        RemoteRefConfig.create(
            allow_remote_refs=args.allow_remote_refs,
            remote_ref_hosts=args.remote_ref_host,
        )
        if args.allow_remote_refs
        else None
    )
    if not args.quiet:
        print(BANNER, file=sys.stderr if args.dry_run else sys.stdout)
    if args.init_config is not None:
        return _run_init_config(args)
    if args.validate_config:
        config_path = args.config or "config.json"
        code = run_config_validation(config_path, args.spec, remote_ref_config=remote_ref_config)
        if args.target is not None:
            _print_target_warnings(args.target, args.allow_action_target_path)
        return code

    spec_path = args.spec if args.spec is not None else "openapi.json"
    comparison_key: Optional[str] = None
    if not args.dry_run:
        try:
            comparison_key = comparison_key_from_environment()
        except ComparisonKeyError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
    exit_code, config = _load_scan_configuration(args, spec_path, remote_ref_config)
    if exit_code is not None:
        return exit_code

    try:
        # Explicit CLI selection replaces the configuration; scopes are not merged.
        write_allowlist = list(args.write_endpoint) if args.write_endpoint else config.get("write_allowlist", [])
        if not isinstance(write_allowlist, list):
            raise ValueError("write_allowlist must be a list")

        if args.allow_write_tests and not write_allowlist:
            print("[WARN] Write tests requested, but write_allowlist is empty; no PATCH requests will be sent. "
                  "Review explicit PATCH entries and independent GET readbacks, then run 'granttrace validate' "
                  "and 'granttrace plan' before scanning.", file=sys.stderr)
        if not args.dry_run and args.insecure:
            print("[WARN] TLS certificate verification is disabled (--insecure); server transport authenticity "
                  "is not verified.", file=sys.stderr)

        auditor = APISentinelAuditor(
            spec_path=spec_path,
            target_base_url=args.target,
            max_workers=args.workers,
            request_delay=args.delay,
            identities_config=config.get("identities"),
            insecure_ssl=args.insecure,
            allow_http=args.allow_http,
            allow_write_tests=args.allow_write_tests,
            readback_config=config.get("readbacks"),
            parameter_values=config.get("parameter_values"),
            write_allowlist=write_allowlist,
            request_timeout=args.timeout,
            max_response_bytes=args.max_response_bytes,
            include_sensitive_evidence=args.include_sensitive_evidence,
            bola_config=config.get("bola"),
            bopla_config=config.get("bopla"),
            remote_ref_config=remote_ref_config,
            offline=bool(args.dry_run),
            allow_action_target_path=args.allow_action_target_path,
            read_authorizations=config.get("read_authorizations"),
            authorize_unverified_reads=bool(args.authorize_unverified_reads),
            identity_isolation=config.get("identity_isolation"),
            trust_env_proxy=bool(args.trust_env_proxy),
        )
        # Local $ref documents become inputs when endpoint schemas resolve.
        # Protect them before running the audit or writing an offline plan.
        endpoints = auditor.parser.get_endpoints()
        _validate_report_paths(args, auditor.parser.source_files)
        if not endpoints:
            print("[WARN] The specification declares no operation under 'paths', so there is nothing to test",
                  file=sys.stderr)
        _print_target_warnings(args.target, args.allow_action_target_path)
        _print_read_authorizations(auditor)
        _warn_shared_gateway_headers(auditor)
        if args.dry_run:
            return _print_dry_run(args, auditor, spec_path, config)
        print("Scan target: " + sanitize_log_text(_display_target(args, auditor)))
        started = time.time()
        auditor.run()
        elapsed = time.time() - started
        _print_scan_summary(auditor)
        _export_reports(args, auditor, spec_path, elapsed, comparison_key)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print("[ERROR] " + sanitize_log_text(sanitize_text(str(exc), secret_values=_published_secrets(locals().get("auditor")))), file=sys.stderr)
        return 2
    except Exception as exc:  # The CLI must not emit a healthy report after a fatal error.
        print("[ERROR] Audit aborted: " + sanitize_log_text(sanitize_text(f"{type(exc).__name__}: {exc}", secret_values=_published_secrets(locals().get("auditor")))), file=sys.stderr)
        return 2

    return _scan_exit_code(args, auditor)


def _check_cli_arguments(args: argparse.Namespace) -> Optional[int]:
    """Reject inconsistent remote-reference and output options before any work."""
    if args.allow_remote_refs and not args.remote_ref_host:
        print("[ERROR] --allow-remote-refs requires at least one --remote-ref-host <HOST>", file=sys.stderr)
        return 2
    if args.remote_ref_host and not args.allow_remote_refs:
        print("[ERROR] --remote-ref-host requires --allow-remote-refs to be set", file=sys.stderr)
        return 2
    for host in args.remote_ref_host:
        try:
            normalize_remote_ref_host(host)
        except InvalidRemoteRefHostError as exc:
            # repr() escapes control and invisible characters in the echoed value.
            print(f"[ERROR] Invalid --remote-ref-host {host!r}: {exc}", file=sys.stderr)
            return 2

    if args.export_sarif is not None:
        if not args.export_sarif.strip() or any(ord(char) < 32 or ord(char) == 127
                                              for char in args.export_sarif):
            print("[ERROR] --export-sarif requires a non-empty output path without control characters",
                  file=sys.stderr)
            return 2
        if args.dry_run or args.init_config is not None or args.validate_config:
            print("[ERROR] --export-sarif requires audit results and cannot be combined with "
                  "--dry-run, --init-config, or --validate-config", file=sys.stderr)
            return 2
    try:
        _validate_report_paths(args)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError):
        print("[ERROR] Invalid report output path", file=sys.stderr)
        return 2
    return None


def _run_init_config(args: argparse.Namespace) -> int:
    """Write an offline configuration draft and its review checklist."""
    if args.config or args.validate_config or args.dry_run or args.allow_write_tests or args.write_endpoint or args.allow_remote_refs or args.remote_ref_host:
        print("[ERROR] --init-config cannot be combined with --config, --validate-config, "
              "--dry-run, --allow-write-tests, --write-endpoint, --allow-remote-refs, or --remote-ref-host", file=sys.stderr)
        return 2
    try:
        output, checklist = write_config_scaffold(
            args.spec if args.spec is not None else "openapi.json", args.init_config
        )
    except Exception as exc:
        print("[ERROR] Cannot create configuration draft: " +
              display_path(str(exc)), file=sys.stderr)
        return 2
    print("[OK] Offline configuration draft: " + display_path(str(output)))
    print("[OK] Review checklist: " + display_path(str(checklist)))
    print("[REVIEW] Needs user input; validation and scans remain blocked until review is complete. "
          "Write tests are disabled.")
    try:
        review = json.loads(Path(checklist).read_text(encoding="utf-8")).get("read_authorization_review", {})
        pending = len(review.get("pending", [])) if isinstance(review, dict) else 0
    except (OSError, ValueError, AttributeError):
        pending = 0
    if pending:
        print(f"[REVIEW] {pending} GET/HEAD operation(s) have no read evidence and are not scanned until you list "
              "them in read_authorizations: see read_authorization_review in the checklist.")
    _print_onboarding(init_guidance(
        _next_path(args.spec if args.spec is not None else "openapi.json") or "<OPENAPI_FILE>",
        _next_path(str(output)) or "<CONFIG_FILE>", _next_path(str(checklist)) or "<CHECKLIST_FILE>",
    ))
    return 0


def _load_scan_configuration(
    args: argparse.Namespace, spec_path: str, remote_ref_config: Optional[RemoteRefConfig],
) -> Tuple[Optional[int], Dict[str, Any]]:
    """Check scan options, load and validate the configuration; an exit code stops the scan."""
    if (args.workers < 1 or args.delay < 0 or args.timeout <= 0 or args.max_response_bytes < 1024
            or not all(math.isfinite(v) for v in (args.delay, args.timeout, args.min_coverage))
            or not 0 <= args.min_coverage <= 100):
        print("[ERROR] Invalid worker, delay, timeout, or response-size option", file=sys.stderr)
        return 2, {}

    config: Dict[str, Any] = {}
    try:
        config = _load_config(args.config)
        raw_spec = _load_spec(spec_path)
    except ValueError as exc:
        safe_err = display_path(sanitize_text(str(exc), secret_values=_onboarding_private_values(config)))
        print(f"[ERROR] {safe_err}", file=sys.stderr)
        return 2, {}

    # Without configured identities the auditor falls back to the built-in mock
    # identities. Refuse a real scan of anything but this machine before any
    # validation that could reach the network; offline dry runs stay available.
    if not args.dry_run and not config.get("identities") and args.target is not None:
        safe_spec = _next_path(spec_path, _onboarding_private_values(config))
        if not is_loopback_target(args.target):
            _print_onboarding(missing_identities_refusal(safe_spec))
            return 2, {}
        _print_onboarding(builtin_identities_warning(safe_spec))

    # Validate write_endpoint options if provided on CLI
    if args.write_endpoint:
        for item in args.write_endpoint:
            is_valid, method, path, canonical, err_msg = parse_operation_key(item)
            if not is_valid or method != "PATCH":
                print(
                    f"[ERROR] Invalid --write-endpoint '{sanitize_log_text(str(item))}': {err_msg or 'must be uppercase PATCH'}",
                    file=sys.stderr,
                )
                return 2, {}

    # If configuration is loaded, run full ConfigValidator semantic validation
    if args.config or args.write_endpoint:
        val_config = dict(config)
        # Explicit CLI selection replaces the configuration; scopes are not merged.
        if args.write_endpoint:
            val_config["write_allowlist"] = list(args.write_endpoint)

        val_result = ConfigValidator.validate(
            val_config,
            raw_spec=raw_spec,
            spec_path=spec_path,
            remote_ref_config=remote_ref_config,
            offline=bool(args.dry_run or args.validate_config),
            allow_offline_unresolved=bool(args.dry_run),
        )
        if not val_result.is_valid:
            private_values = _onboarding_private_values(config)
            safe_cfg_path = display_path(sanitize_text(args.config or "CLI configuration", secret_values=private_values))
            error_word = "error" if val_result.summary.errors_count == 1 else "errors"
            print(
                f"[ERROR] Configuration validation failed for '{safe_cfg_path}' "
                f"({val_result.summary.errors_count} {error_word} found):",
                file=sys.stderr,
            )
            _print_issues(val_result.errors, private_values)
            _print_issues(val_result.warnings, private_values)
            _print_validation_failure(spec_path, args.config, val_result.summary.errors_count,
                                      val_result.summary.warnings_count, private_values)
            return 2, {}
        _print_issues(val_result.warnings, _onboarding_private_values(config))

    if args.target is None and not args.dry_run:
        # The 2.x flag form: a scan without --target (the 'scan' command requires it while parsing).
        print("[ERROR] A scan needs --target <URL>, the base URL of an authorized test API. No requests were sent.",
              file=sys.stderr)
        _print_onboarding([
            "[NEXT] Review the request plan offline first:",
            "       granttrace plan --spec <OPENAPI_FILE> --config <CONFIG_FILE>",
            "[NEXT] Or run the built-in demo, which needs no target: granttrace demo",
        ])
        return 2, {}
    return None, config


def _print_target_warnings(target: str, allow_action_target_path: Union[bool, str]) -> None:
    """Warn about the target's own path (R-4, RC-2): fixed texts and positions only, never the segment."""
    for warning in target_path_warnings(target):
        print(f"[WARN] Target path segment {warning['segment']}: {warning['safety_reason']} "
              f"(safety_signal={warning['safety_signal']})", file=sys.stderr)
    positions = target_path_action_segments(target)
    if not positions:
        return
    listed = ", ".join(str(position) for position in positions)
    if target_path_authorization_matches(target, allow_action_target_path):
        scope = "exact path" if isinstance(allow_action_target_path, str) else "configured target"
        print(f"[WARN] Target path segment(s) {listed} name a state-changing action; authorized by the operator "
              f"({scope}); every request is sent below it (safety_signal=target_path)", file=sys.stderr)
    else:
        print(f"[WARN] Target path segment(s) {listed} name a state-changing action; the scan refuses this target "
              "unless --allow-action-target-path <exact target path> authorizes it (safety_signal=target_path)",
              file=sys.stderr)


def _print_read_authorizations(auditor: APISentinelAuditor) -> None:
    """Itemize every read operation allowed without the policy's own read evidence (RC-3); never silent.

    An entry that names no documented operation never gets here: the configuration preflight refuses
    it before the scan (the Python API records it as unmatched_operator_authorizations).
    """
    record = auditor.read_authorization_record()
    for item in record["unverified_authorized"]:
        print(f"[WARN] Read authorized without read evidence: {item['endpoint']} "
              f"(authorization_source={item['authorization_source']})", file=sys.stderr)
    refused = [item for item in record["operations"] if item["risk_class"] == "UNKNOWN" and not item["allowed"]]
    if not refused:
        return
    print(f"[INFO] {len(refused)} read operation(s) have no consistent read evidence (UNKNOWN) and are refused; "
          "see read_authorization in 'granttrace plan'", file=sys.stderr)
    reads = [item for item in record["operations"] if _operation_method(item["endpoint"]) in ("GET", "HEAD")]
    refused_reads = [item for item in refused if _operation_method(item["endpoint"]) in ("GET", "HEAD")]
    if reads and not any(item["allowed"] for item in reads):
        print(f"[WARN] None of the {len(reads)} documented GET/HEAD operation(s) is allowed, so this scan tests "
              "none of them. Operations without an operationId, or with one that does not start with a read verb "
              "(such as user_details or ordersIndex), have no read evidence; see docs/read-only-request-policy.md", file=sys.stderr)
    if refused_reads:
        print("[INFO] To send them: list each operation you have confirmed only reads in read_authorizations "
              "(\"GET /path\"), or, against a test environment, pass --authorize-unverified-reads to release "
              "every UNKNOWN GET/HEAD; neither releases an operation with a write signal", file=sys.stderr)
    else:
        print("[INFO] To send them: list each operation you have confirmed only reads in read_authorizations "
              "(\"POST /path\"); --authorize-unverified-reads never releases a POST", file=sys.stderr)


def _operation_method(endpoint: str) -> str:
    """The method of a ``METHOD /path`` operation key."""
    return endpoint.split(" ", 1)[0]


def _warn_shared_gateway_headers(auditor: APISentinelAuditor) -> None:
    """State on the console that an authorized shared header leaves the backend identity binding unverified."""
    isolation = auditor.identity_isolation_record()
    if not isinstance(isolation, dict):
        return
    shared = ", ".join(repr(name) for name in isolation["shared_in_scan"]) or "none of them"
    print("[WARN] identity_isolation.shared_gateway_headers authorizes "
          + ", ".join(repr(name) for name in isolation["shared_gateway_headers"])
          + f"; identities share {shared}. The backend identity binding is unverified: a CONFIRMED or "
          "SUSPICIOUS result can come from the server treating identities as one caller. "
          "Reports mark this under identity_isolation.", file=sys.stderr)


def _print_dry_run(args: argparse.Namespace, auditor: APISentinelAuditor, spec_path: str,
                   config: Dict[str, Any]) -> int:
    """Print and optionally export the offline plan; no target request is sent."""
    plan = auditor.build_plan()
    isolation = auditor.identity_isolation_record()
    if isinstance(isolation, dict):
        plan["identity_isolation"] = isolation
    print(json.dumps(plan, indent=2, ensure_ascii=False))
    if args.export_json:
        _ensure_parent(args.export_json)
        with open(args.export_json, "w", encoding="utf-8") as handle:
            json.dump(plan, handle, indent=2, ensure_ascii=False)
    private_values = _onboarding_private_values(config)
    _print_onboarding(plan_guidance(
        _next_path(spec_path, private_values) or "<OPENAPI_FILE>",
        _next_path(args.config, private_values), plan,
        builtin_identities=not config.get("identities"),
    ))
    return 0


def _display_target(args: argparse.Namespace, auditor: APISentinelAuditor) -> str:
    """The target as reports and the console show it: sanitized, or omitted for BOPLA scans."""
    if auditor.bopla_config:
        return "[BOPLA TARGET OMITTED]"
    return sanitize_url(args.target, secret_values=auditor.secret_values())


def _preserve_spec_metadata(source: Dict[str, Any], sanitized: Dict[str, Any]) -> Dict[str, Any]:
    if "endpoint" in source:
        sanitized["endpoint"] = source["endpoint"]
    if "operation_id" in source:
        sanitized["operation_id"] = source["operation_id"]
    return sanitized


def _export_reports(args: argparse.Namespace, auditor: APISentinelAuditor, spec_path: str,
                    elapsed: float, comparison_key: Optional[str] = None) -> None:
    """Write the HTML report and the optional JSON and SARIF exports."""
    with PROPERTY_EVIDENCE_LOCK:
        report_stats = dict(auditor.stats)
        report_results = (list(auditor.results) if not auditor.bopla_config else [
            _preserve_spec_metadata(item, sanitize_property_record(item, auditor.secret_values(), omit_responses=True))
            for item in auditor.results])
        report_findings = (list(auditor.findings) if not auditor.bopla_config else [
            _preserve_spec_metadata(item, sanitize_property_record(item, auditor.secret_values(), omit_responses=True))
            for item in auditor.findings])
    # The evidence boundary already redacts the scanner's own credentials in both modes (issue #125);
    # every report section that carries evidence is checked once more before it is written.
    credentials = auditor.config_secret_values()
    report_results = redact_credentials(report_results, credentials)
    report_findings = redact_credentials(report_findings, credentials)
    _ensure_parent(args.output)
    reproduction_secrets = set(auditor.secret_values())
    for identity_name in auditor.identities:
        if identity_name != "roles":
            reproduction_secrets.update(auditor.identity_headers(identity_name).values())
    raw_roles = auditor.identities.get("roles")
    role_headers = (
        {
            role_name: auditor.identity_headers(role_name)
            for role_name in raw_roles
            if isinstance(role_name, str) and isinstance(raw_roles.get(role_name), dict)
        }
        if isinstance(raw_roles, dict)
        else {}
    )
    for role_map in role_headers.values():
        reproduction_secrets.update(role_map.values())
    reproduction_templates = build_reproduction_templates(
        report_findings,
        auditor.identity_headers("visitor"),
        reproduction_secrets,
        role_headers=role_headers,
        lang=args.report_lang,
    )
    report_target = _display_target(args, auditor)
    report_rbac = redact_credentials(auditor.rbac_matrix_record(), credentials)
    report_read_authorization = redact_credentials(auditor.read_authorization_record(), credentials)
    report_isolation = redact_credentials(auditor.identity_isolation_record(), credentials)
    if not isinstance(report_isolation, dict):
        report_isolation = None
    SecurityReportGenerator.generate(
        stats=report_stats,
        findings=report_findings,
        results=report_results,
        target_url=report_target,
        output_path=args.output,
        reproduction_templates=reproduction_templates,
        secret_values=auditor.secret_values(),
        rbac_matrix=report_rbac,
        read_authorization=report_read_authorization,
        isolation_notice=report_isolation,
        lang=args.report_lang,
        tls_verified=not args.insecure,
    )
    print(f"[OK] HTML report: {args.output}")

    if args.export_json:
        _ensure_parent(args.export_json)
        with open(args.export_json, "w", encoding="utf-8") as handle:
            json_payload = {
                "tool_version": __version__,
                "report_schema_version": 2,
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "elapsed_seconds": round(elapsed, 3),
                "target": report_target,
                "stats": report_stats,
                "results": report_results,
                "findings": report_findings,
            }
            if report_rbac:
                json_payload["rbac_matrix"] = report_rbac
            # RC-3: how every read operation was authorized, and every unverified one that was sent.
            json_payload["read_authorization"] = report_read_authorization
            if auditor.target_path_authorization:
                json_payload["target_path_authorization"] = dict(auditor.target_path_authorization)
            if report_isolation:
                # Shared gateway headers authorized by configuration; the backend binding is not verified.
                json_payload["identity_isolation"] = report_isolation
            if args.insecure:
                json_payload["tls_verification"] = False
            if comparison_key is not None:
                # Keyed, credential-free fingerprints that let `granttrace diff` verify that two scans
                # used the same target, identities, specification, policy and resources. Only written
                # when the user supplied a comparison key, so reports carry no enumerable fingerprints
                # by default.
                json_payload["comparison_context"] = build_comparison_context(
                    key=comparison_key, target=args.target, identities=auditor.identities,
                    endpoints=auditor.parser.get_endpoints(),
                    security_schemes=specification_security_schemes(auditor.parser.raw_spec),
                    parameter_values=auditor.parameter_values,
                    bola_config=auditor.bola_config, bopla_config=auditor.bopla_config,
                    readback_config=auditor.readback_config, write_allowlist=auditor.write_allowlist,
                    read_authorizations=auditor.read_authorizations,
                    authorize_unverified_reads=auditor.authorize_unverified_reads,
                    secret_values=auditor.config_secret_values(),
                    volatile_operations=auditor.volatile_operations(),
                )
            json.dump(
                json_payload,
                handle,
                indent=2,
                ensure_ascii=False,
            )
        print(f"[OK] JSON report: {args.export_json}")
    if args.export_sarif is not None:
        _ensure_parent(args.export_sarif)
        SarifReportGenerator.generate(
            results=report_results,
            target_url=report_target,
            output_path=args.export_sarif,
            secret_values=auditor.config_secret_values(),
            spec_path=spec_path,
        )
        print("[OK] SARIF report: " + sanitize_log_text(
            sanitize_text(args.export_sarif, secret_values=auditor.secret_values())
        ))


_ATTENTION_VERDICTS = ("SUSPICIOUS", "INCONCLUSIVE", "ERROR")
_SUMMARY_LIMIT = 10


def _summary_reason(record: Dict[str, Any]) -> str:
    """The fixed reason code of a result: its safety signal or reason category, never free text."""
    evidence = record.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    for key in ("safety_signal", "reason_category"):
        value = record.get(key) or evidence.get(key)
        if isinstance(value, str) and value:
            return sanitize_log_text(value)
    return "unspecified"


def _print_scan_summary(auditor: APISentinelAuditor) -> None:
    """List what the scan found and what it could not test: operation keys and fixed codes only."""
    with PROPERTY_EVIDENCE_LOCK:
        results = [dict(item) for item in auditor.results if isinstance(item, dict)]

    def label(record: Dict[str, Any]) -> str:
        # Operation keys come from the specification and appear unredacted in every report, as here.
        check = sanitize_log_text(str(record.get("check", "?")))
        endpoint = sanitize_log_text(str(record.get("endpoint", "?")))
        return f"{check:<16} {endpoint}"

    confirmed = [item for item in results if item.get("verdict") == "CONFIRMED"]
    if confirmed:
        print(f"Confirmed findings ({len(confirmed)}):")
        for item in confirmed[:_SUMMARY_LIMIT]:
            print("  - " + label(item))
        if len(confirmed) > _SUMMARY_LIMIT:
            print(f"  ... and {len(confirmed) - _SUMMARY_LIMIT} more in the reports")
    attention = [item for item in results if item.get("verdict") in _ATTENTION_VERDICTS]
    if attention:
        print(f"Needs review ({len(attention)}):")
        for item in attention[:_SUMMARY_LIMIT]:
            print(f"  - {item.get('verdict', '?'):<12} {label(item)} ({_summary_reason(item)})")
        if len(attention) > _SUMMARY_LIMIT:
            print(f"  ... and {len(attention) - _SUMMARY_LIMIT} more in the reports")
    skipped = [item for item in results if item.get("verdict") == "SKIPPED"]
    if skipped:
        reasons: Dict[str, int] = {}
        for item in skipped:
            reason = _summary_reason(item)
            reasons[reason] = reasons.get(reason, 0) + 1
        print(f"Not tested ({len(skipped)}): " + ", ".join(
            f"{reason} x{count}" for reason, count in sorted(reasons.items(), key=lambda pair: (-pair[1], pair[0]))))
        if reasons.get("unverified_read"):
            print("  unverified_read: no read evidence in the operationId; authorize reviewed reads with "
                  "read_authorizations (see 'granttrace plan')")
    if confirmed or attention or skipped:
        print("Full evidence and remediation are in the reports below.")


def _scan_exit_code(args: argparse.Namespace, auditor: APISentinelAuditor) -> int:
    """Apply the --fail-on-* and --min-coverage gates to the finished scan."""
    if args.fail_on_error and (
        auditor.stats.get("error_count", 0) > 0
        or auditor.stats.get("inconclusive_count", 0) > 0
        or auditor.stats.get("conclusive_count", 0) == 0
    ):
        return 2
    if auditor.stats.get("conclusive_coverage_pct", 0) < args.min_coverage:
        return 2
    if args.fail_on_suspicious and auditor.stats.get("suspicious_count", 0) > 0:
        return 2
    if args.fail_on_vuln and auditor.stats.get("confirmed", 0) > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

