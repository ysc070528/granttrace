# -*- coding: utf-8 -*-
"""Authoritative configuration validation engine for GrantTrace.

Provides offline, comprehensive semantic validation for GrantTrace configuration
files. Reuses the exact security rules and constraints enforced by the auditor
and transaction managers without requiring external dependencies like jsonschema.

ConfigValidator combines the section checks in granttrace.config_validation; import
it and its result types from here.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from granttrace.config_validation.base import ConfigIssue, ConfigValidationResult, ValidationSummary
from granttrace.config_validation.bola import BolaChecks
from granttrace.config_validation.identities import IdentityChecks
from granttrace.config_validation.readbacks import ReadbackChecks
from granttrace.config_validation.spec_checks import SpecChecks
from granttrace.evidence import safe_diagnostic_value
from granttrace.identity_auth import SpecAuth, identity_isolation_settings
from granttrace.remote_refs import RemoteRefConfig, RemoteRefOfflineBlockedError
from granttrace.scan_safety import read_authorization_key

__all__ = ["ConfigIssue", "ConfigValidationResult", "ConfigValidator", "ValidationSummary"]


class ConfigValidator(SpecChecks, IdentityChecks, ReadbackChecks, BolaChecks):
    """Authoritative semantic validator for GrantTrace configuration objects."""

    @classmethod
    def validate(
        cls, config: Any, raw_spec: Optional[Dict[str, Any]] = None, *, spec_path: Optional[str] = None, remote_ref_config: Optional[RemoteRefConfig] = None, offline: bool = True, allow_offline_unresolved: bool = False,
    ) -> ConfigValidationResult:
        """Validate a loaded configuration mapping and collect all issues without early exit."""
        issues: List[ConfigIssue] = []
        summary = ValidationSummary()

        root_issue = cls._root_issue(config)
        if root_issue is not None:
            return cls._result([root_issue], summary)
        cls._check_numbers(config, issues)
        cls._check_top_level_keys(config, issues)

        # A malformed identity_isolation authorizes no shared header (fail closed) and is an error itself.
        shared_gateway_headers, isolation_issues = identity_isolation_settings(config.get("identity_isolation"))
        for path, message in isolation_issues:
            issues.append(ConfigIssue(
                path=path, message=message,
                expected="identity_isolation: {\"shared_gateway_headers\": [application-level gateway header names]}",
                actual="value omitted",
            ))
        spec_auth = cls._spec_auth(
            raw_spec, issues, spec_path=spec_path, remote_ref_config=remote_ref_config,
            offline=offline, allow_offline_unresolved=allow_offline_unresolved,
            resolve_operations=bool(shared_gateway_headers),
        )
        allowlisted_set: Set[str] = set()
        readbacks_set: Set[str] = set()
        cls._run_section(config, "identities", "valid identities object", issues, lambda value: (
            cls._validate_identities_section(value, issues, summary, spec_auth=spec_auth,
                                             shared_gateway_headers=shared_gateway_headers)))
        cls._run_section(config, "write_allowlist", "list of strings", issues, lambda value: (
            cls._validate_write_allowlist_section(value, issues, summary, allowlisted_set)))
        cls._run_section(
            config, "readbacks", "dict mapping operation keys to readback configurations", issues,
            lambda value: cls._validate_readbacks_section(value, issues, summary, readbacks_set))
        cls._check_allowlisted_readbacks(allowlisted_set, readbacks_set, issues)
        cls._run_section(config, "parameter_values", "dict indexed by operation keys", issues, lambda value: (
            cls._validate_parameter_values_section(value, issues, summary)))
        cls._run_section(config, "parameter_values", "dict indexed by operation keys", issues, lambda value: (
            cls._validate_parameter_value_credentials(value, config.get("identities"), spec_auth, issues)))
        cls._run_section(config, "bola", "dict indexed by operation keys", issues, lambda value: (
            cls._validate_bola_section(value, issues, summary)))
        if "bopla" in config:
            cls._validate_bopla_section(config["bopla"], issues, summary)
        if "read_authorizations" in config:
            cls._validate_read_authorizations_section(config["read_authorizations"], issues)

        checked_parameters: Set[Tuple[str, str]] = set()
        cls._validate_configured_readback_parameters(config, issues, checked_parameters)
        if raw_spec is not None:
            cls._validate_spec_cross_checks(config, raw_spec, issues, spec_path=spec_path, seen=checked_parameters, remote_ref_config=remote_ref_config, offline=offline, allow_offline_unresolved=allow_offline_unresolved)
        return cls._result(issues, summary)

    @staticmethod
    def _validate_read_authorizations_section(value: Any, issues: List[ConfigIssue]) -> None:
        """read_authorizations (RC-1): a list of exact 'GET /path', 'HEAD /path' or 'POST /path' operation keys."""
        if not isinstance(value, list):
            issues.append(ConfigIssue(
                path="read_authorizations",
                message="'read_authorizations' must be a list of 'GET /path', 'HEAD /path' or 'POST /path' strings",
                expected="list of operation keys", actual=safe_diagnostic_value(type(value).__name__)))
            return
        seen_keys: Set[str] = set()
        for index, entry in enumerate(value):
            canonical = read_authorization_key(entry)
            if canonical is None:
                issues.append(ConfigIssue(
                    path=f"read_authorizations[{index}]",
                    message="Each read authorization names one documented read operation exactly",
                    expected="'GET /path', 'HEAD /path' or 'POST /path' (the template as documented)",
                    actual=safe_diagnostic_value(type(entry).__name__)))
            elif canonical in seen_keys:
                issues.append(ConfigIssue(
                    path=f"read_authorizations[{index}]",
                    message="Duplicate read authorization entry",
                    expected="unique operation keys in read_authorizations",
                    actual="duplicate operation key",
                    is_warning=True))
            else:
                seen_keys.add(canonical)

    @staticmethod
    def _result(issues: List[ConfigIssue], summary: ValidationSummary) -> ConfigValidationResult:
        errors = [issue for issue in issues if not issue.is_warning]
        summary.total_issues = len(issues)
        summary.errors_count = len(errors)
        summary.warnings_count = len(issues) - len(errors)
        return ConfigValidationResult(is_valid=(len(errors) == 0), issues=issues, summary=summary)

    @classmethod
    def _root_issue(cls, config: Any) -> Optional[ConfigIssue]:
        """The issue that stops validation before any section: a non-object or too deep root."""
        if not isinstance(config, dict):
            return ConfigIssue(
                path="<root>",
                message="Configuration root must be a JSON object",
                expected="dict / JSON object",
                actual=safe_diagnostic_value(config),
            )
        # Defend against malicious or circular payloads before walking them.
        if not cls._check_depth(config, 0, cls.MAX_RECURSION_DEPTH):
            return ConfigIssue(
                path="<root>",
                message=f"Configuration nesting exceeds maximum supported depth of {cls.MAX_RECURSION_DEPTH}",
                expected=f"depth <= {cls.MAX_RECURSION_DEPTH}",
                actual="excessive nesting",
            )
        return None

    @classmethod
    def _check_numbers(cls, config: Dict[str, Any], issues: List[ConfigIssue]) -> None:
        """Reject NaN and Infinity outside the bopla section."""
        try:
            # BOPLA diagnostics never echo policy keys or binding values. Its
            # dedicated validator checks finite numbers without interpolating input.
            cls._check_no_nan_or_inf({key: value for key, value in config.items() if key != "bopla"}, "", issues)
        except Exception as exc:
            issues.append(
                ConfigIssue(
                    path="<root>",
                    message=f"Error inspecting numeric values: {exc}",
                    expected="valid JSON values",
                    actual=safe_diagnostic_value(type(exc).__name__),
                )
            )

    @classmethod
    def _check_top_level_keys(cls, config: Dict[str, Any], issues: List[ConfigIssue]) -> None:
        """Unrecognized keys with typo hints, and the $schema and description strings."""
        for key in list(config.keys()):
            if key not in cls.KNOWN_TOP_LEVEL_KEYS:
                closest = cls._find_closest_match(str(key), sorted(cls.KNOWN_TOP_LEVEL_KEYS))
                suggestion = f"Did you mean '{closest}'?" if closest else None
                issues.append(
                    ConfigIssue(
                        path=str(key),
                        message=f"Unrecognized top-level configuration key '{key}'",
                        expected=f"one of {sorted(cls.KNOWN_TOP_LEVEL_KEYS)}",
                        actual=safe_diagnostic_value(key),
                        suggestion=suggestion,
                    )
                )
        if "$schema" in config and not isinstance(config["$schema"], str):
            issues.append(
                ConfigIssue(
                    path="$schema",
                    message="$schema declaration must be a string",
                    expected="string",
                    actual=safe_diagnostic_value(config["$schema"]),
                )
            )
        if "description" in config and not isinstance(config["description"], str):
            issues.append(
                ConfigIssue(
                    path="description",
                    message="Description must be a string",
                    expected="string",
                    actual=safe_diagnostic_value(config["description"]),
                )
            )

    @classmethod
    def _spec_auth(
        cls, raw_spec: Optional[Dict[str, Any]], issues: List[ConfigIssue], *, spec_path: Optional[str],
        remote_ref_config: Optional[RemoteRefConfig], offline: bool, allow_offline_unresolved: bool,
        resolve_operations: bool = False,
    ) -> SpecAuth:
        """The credentials the specification declares; nothing declared and an issue on failure."""
        try:
            return cls._extract_spec_auth(
                raw_spec,
                spec_path=spec_path,
                remote_ref_config=remote_ref_config,
                offline=offline,
                resolve_operations=resolve_operations,
            )
        except RemoteRefOfflineBlockedError as exc:
            issues.append(ConfigIssue(
                path="<spec>.securitySchemes",
                message=f"Specification contains remote security scheme $ref which cannot be fetched in offline validation mode: {exc}",
                expected="locally resolvable security schemes without remote network requests",
                actual="unresolved_reference",
                suggestion="Provide a locally resolvable specification or run an online scan with --allow-remote-refs",
                is_warning=allow_offline_unresolved,
            ))
        except (TypeError, ValueError) as exc:
            issues.append(ConfigIssue(
                path="<spec>.securitySchemes",
                message=f"Invalid specification authentication definitions: {exc}",
                expected="object-valued securityDefinitions, components, and securitySchemes",
                actual="malformed specification structure",
            ))
        return SpecAuth()

    @staticmethod
    def _run_section(
        config: Dict[str, Any], key: str, expected: str, issues: List[ConfigIssue], check: Callable[[Any], None],
    ) -> None:
        """Run one section's checks when present; an unexpected failure becomes an issue."""
        if key not in config:
            return
        try:
            check(config[key])
        except Exception as exc:
            issues.append(
                ConfigIssue(
                    path=key,
                    message=f"Validation failed on {key} section: {exc}",
                    expected=expected,
                    actual=safe_diagnostic_value(type(exc).__name__),
                )
            )

    @staticmethod
    def _check_allowlisted_readbacks(
        allowlisted: Set[str], readbacks: Set[str], issues: List[ConfigIssue],
    ) -> None:
        """Every write_allowlist operation needs a readback, even when 'readbacks' is absent."""
        for missing_op in sorted(allowlisted - readbacks):
            issues.append(
                ConfigIssue(
                    path=f"readbacks.{missing_op}",
                    message=f"Operation '{missing_op}' is in write_allowlist but missing an independent GET readback mapping",
                    expected=f"an entry in 'readbacks' for '{missing_op}'",
                    actual="missing",
                    suggestion=f"Define readback mapping under 'readbacks' for '{missing_op}' with method 'GET' and field_map",
                )
            )
