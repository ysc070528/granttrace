"""Cross-checks between the configuration and the OpenAPI specification."""

from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path
from urllib.parse import quote
from typing import Any, Dict, List, Optional, Set, Tuple

from granttrace.config_validation.base import ConfigIssue, ValidatorBase
from granttrace.generator import SmartDataGenerator
from granttrace.identity_auth import SpecAuth
from granttrace.models import parse_operation_key
from granttrace.parameters import ParameterSerializationError, normalize_parameter_value
from granttrace.parser import OpenAPIParser
from granttrace.remote_refs import RemoteRefConfig, RemoteRefOfflineBlockedError, sanitize_error_message
from granttrace.scan_safety import (
    concrete_path_risk,
    read_authorization_key,
    read_clearance,
    read_decision,
)


class SpecChecks(ValidatorBase):
    """Operations, parameter schemas and authentication declared by the specification."""

    @classmethod
    def _validate_spec_cross_checks(
        cls, config: Dict[str, Any], raw_spec: Dict[str, Any], issues: List[ConfigIssue],
        *, spec_path: Optional[str], seen: Set[Tuple[str, str]], remote_ref_config: Optional[RemoteRefConfig] = None, offline: bool = True, allow_offline_unresolved: bool = False,
    ) -> None:
        try:
            if spec_path is not None:
                endpoints = OpenAPIParser(spec_path, remote_ref_config=remote_ref_config, offline=offline).get_endpoints()
            else:
                # A mapping has no base directory for relative file references.
                # A temporary root permits internal refs without guessing a source path.
                with tempfile.TemporaryDirectory(prefix="granttrace-config-spec-") as directory:
                    source = Path(directory) / "openapi.json"
                    source.write_text(json.dumps(raw_spec, allow_nan=False), encoding="utf-8")
                    endpoints = OpenAPIParser(
                        str(source),
                        remote_ref_config=remote_ref_config,
                        offline=offline,
                    ).get_endpoints()
        except RemoteRefOfflineBlockedError as exc:
            issues.append(ConfigIssue(
                path="<spec>",
                message=f"Specification contains remote $ref which cannot be fetched in offline validation mode: {exc}",
                expected="locally resolvable operations and parameter schemas without remote network requests",
                actual="unresolved_reference",
                suggestion="Provide a locally resolvable specification or run an online scan with --allow-remote-refs",
                is_warning=allow_offline_unresolved,
            ))
            return
        except Exception as exc:
            issues.append(ConfigIssue(
                path="<spec>",
                message=f"Selected specification operation metadata could not be resolved for cross-checking: {exc}",
                expected="locally resolvable operations and parameter schemas without remote network requests",
                actual=type(exc).__name__,
                suggestion=("Pass the original spec_path when validating a mapping with relative file references"
                            if spec_path is None else "Fix the specification's local references and supported schemas"),
            ))
            return

        for endpoint in endpoints:
            if endpoint.get("unresolved_schema_error"):
                sanitized_err = sanitize_error_message(endpoint["unresolved_schema_error"])
                issues.append(ConfigIssue(
                    path=f"{endpoint['method']} {endpoint['path']}",
                    message=f"Endpoint schema could not be resolved safely: {sanitized_err}",
                    expected="resolvable endpoint schema without unresolvable remote dependencies",
                    actual="unresolved_reference",
                    suggestion="Fix the reference or provide a resolvable local specification",
                    is_warning=allow_offline_unresolved,
                ))

        operations = {f"{endpoint['method']} {endpoint['path']}": endpoint for endpoint in endpoints}
        allowlist = config.get("write_allowlist")
        if isinstance(allowlist, list):
            for index, operation in enumerate(allowlist):
                cls._check_spec_operation(operation, f"write_allowlist[{index}]", operations, issues)
        for section in ("bola", "parameter_values", "readbacks"):
            entries = config.get(section)
            if isinstance(entries, dict):
                for operation in entries:
                    cls._check_spec_operation(operation, f"{section}.{operation}", operations, issues)

        bopla_entries = config.get("bopla")
        if isinstance(bopla_entries, dict):
            for index, operation in enumerate(bopla_entries):
                cls._check_spec_operation(operation, f"bopla[{index}]", operations, issues)
        cls._check_read_only_policy(config, operations, issues)

        for operation, endpoint in operations.items():
            # Anonymous probes reuse the selected Owner URL; they do not select
            # a separate resource from Anonymous parameter values.
            for role in ("owner", "visitor"):
                values, origins = cls._effective_parameter_values(config, operation, role)
                cls._check_parameter_schemas(endpoint.get("parameters"), values, origins, issues, seen)

        readbacks = config.get("readbacks")
        if not isinstance(readbacks, dict):
            return
        for operation, mapping in readbacks.items():
            if not isinstance(mapping, dict) or operation not in operations:
                continue
            method, path = mapping.get("method"), mapping.get("path")
            if method != "GET" or not isinstance(path, str) or not path.startswith("/"):
                continue
            read_operation = f"GET {path}"
            documented = operations.get(read_operation)
            if documented is None:
                issues.append(ConfigIssue(
                    path=f"readbacks.{operation}.path",
                    message="Independent GET readback is not declared in the selected specification",
                    expected="a documented GET operation, or a manually verified external readback contract",
                    actual="GET operation absent from specification",
                    suggestion="Confirm this readback path and its parameters manually; runtime readback and recovery checks still apply",
                    is_warning=True,
                ))
            values, origins = cls._effective_parameter_values(config, read_operation, "visitor")
            extra_values = mapping.get("parameter_values")
            if isinstance(extra_values, dict):
                values.update(extra_values)
                origins.update({name: f"readbacks.{operation}.parameter_values.{name}" for name in extra_values})
            if documented is not None:
                cls._check_parameter_schemas(documented.get("parameters"), values, origins, issues, seen)
            parameters = mapping.get("parameters", (documented or operations[operation]).get("parameters"))
            cls._check_parameter_schemas(parameters, values, origins, issues, seen)

    @classmethod
    def _check_read_only_policy(
        cls, config: Dict[str, Any], operations: Dict[str, Dict[str, Any]], issues: List[ConfigIssue],
    ) -> None:
        """Warn about every configured read operation, and every filled value, the read-only policy refuses.

        The scan applies the same rules (read_only_risk on the operation, concrete_path_risk on the
        path filled with the Owner's and the Visitor's values) and reports the operation as SKIPPED
        with reason_category safety_policy; no request is sent. A warning here says so before any
        scan. Only safe-to-display signals are reported, never metadata or values.
        """
        reported: Set[str] = set()
        bola = config.get("bola") if isinstance(config.get("bola"), dict) else {}
        authorized = cls._check_read_authorizations(config, operations, bola, issues)
        for section in ("bola", "parameter_values", "bopla"):
            entries = config.get(section)
            if not isinstance(entries, dict):
                continue
            for operation in entries:
                endpoint = operations.get(operation) if isinstance(operation, str) else None
                if endpoint is None or operation in reported:
                    continue
                method = endpoint.get("method")
                policy = bola.get(operation) if isinstance(bola, dict) else None
                if method not in ("GET", "HEAD") and not (
                        method == "POST" and isinstance(policy, dict) and policy.get("read_only") is True):
                    continue
                decision = read_decision(endpoint, authorized=operation in authorized)
                if not decision["allowed"]:
                    # RC-1: only warn when the policy still refuses the operation after read_authorizations.
                    reported.add(operation)
                    if decision["risk"].get("safety_signal") == "unverified_read":
                        issues.append(cls._unknown_read_issue(f"{section}.{operation}", decision))
                    else:
                        issues.append(cls._read_only_policy_issue(f"{section}.{operation}", decision["risk"]))
        # The documented reads whose metadata or operator authorization cleared a homograph or singular
        # resource literal: a filled path that routes to an allowed one keeps that literal, as in the scan.
        clearances: List[str] = []
        for key, endpoint in operations.items():
            if endpoint.get("method") not in ("GET", "HEAD"):
                continue
            decision = read_decision(endpoint, authorized=key in authorized)
            cleared = read_clearance(endpoint) if decision["risk_class"] == "READ" else decision["operator_clearance"]
            if cleared:
                clearances.append(cleared)
        for operation, endpoint in operations.items():
            method = str(endpoint.get("method", ""))
            raw_path = str(endpoint.get("path", ""))
            template_probe = re.sub(r"\{[^}]+\}", "0", raw_path)
            if (operation in reported or method not in ("GET", "HEAD")
                    or concrete_path_risk(method, template_probe, read_clearances=clearances) is not None):
                continue
            for role in ("owner", "visitor"):
                values, origins = cls._effective_parameter_values(config, operation, role)
                used: List[str] = []

                def fill(match: "re.Match[str]") -> str:
                    name = match.group(1)
                    if name in values and isinstance(values[name], (str, int, float)) \
                            and not isinstance(values[name], bool):
                        used.append(name)
                        return quote(str(values[name]), safe="")
                    return "0"
                path = re.sub(r"\{([^}]+)\}", fill, raw_path)
                if not used:
                    continue
                risk = concrete_path_risk(method, path, read_clearances=clearances)
                if risk is not None:
                    reported.add(operation)
                    def probe_single(candidate: str) -> str:
                        def fill_one(match: "re.Match[str]") -> str:
                            if match.group(1) == candidate:
                                return quote(str(values[candidate]), safe="")
                            return "0"

                        return re.sub(r"\{([^}]+)\}", fill_one, raw_path)

                    culprits = [
                        name for name in used
                        if concrete_path_risk(
                            method,
                            probe_single(name),
                            read_clearances=clearances,
                        ) is not None
                    ]
                    origin = origins.get((culprits or used)[0], f"parameter_values.{operation}.{role}")
                    issues.append(cls._read_only_policy_issue(origin.rsplit(".", 1)[0], risk))
                    break

    @classmethod
    def _check_read_authorizations(
        cls, config: Dict[str, Any], operations: Dict[str, Dict[str, Any]], bola: Any,
        issues: List[ConfigIssue],
    ) -> Set[str]:
        """Cross-check read_authorizations (RC-1) against the documented operations; return the valid keys.

        An entry must name a documented GET, HEAD or POST operation exactly (an error otherwise). An
        entry for an operation with a hard write signal releases nothing (a warning), and one for a
        POST that is not declared read_only: true sends nothing (a warning). No metadata is echoed.
        """
        entries = config.get("read_authorizations")
        if not isinstance(entries, list):
            return set()
        valid: Set[str] = set()
        for index, entry in enumerate(entries):
            key = read_authorization_key(entry)
            if key is None:
                continue  # reported by the section check
            endpoint = operations.get(key)
            if endpoint is None:
                issues.append(ConfigIssue(
                    path=f"read_authorizations[{index}]",
                    message="This read authorization names no documented GET, HEAD or POST operation; it authorizes nothing",
                    expected="an operation key exactly as documented, for example 'GET /orders/{order_id}'",
                    actual="no documented operation with this method and template",
                    suggestion="Copy the operation key from the 'granttrace plan' or 'granttrace init' output"))
                continue
            valid.add(key)
            decision = read_decision(endpoint, authorized=True)
            if decision["authorization_ineffective"]:
                issues.append(ConfigIssue(
                    path=f"read_authorizations[{index}]",
                    message="The operation has a hard write signal (its path or another request signal); an operator "
                            "authorization never releases it and the scan still refuses the operation",
                    expected="an UNKNOWN operation, or one refused only because of its specification metadata",
                    actual=f"safety_signal={decision['risk'].get('safety_signal', 'unspecified')}",
                    suggestion="Remove the entry; the operation is not scanned", is_warning=True))
            policy = bola.get(key) if isinstance(bola, dict) else None
            if key.startswith("POST ") and not (isinstance(policy, dict) and policy.get("read_only") is True):
                issues.append(ConfigIssue(
                    path=f"read_authorizations[{index}]",
                    message="A POST is sent only when bola declares it read_only: true with a body; this "
                            "authorization alone sends nothing",
                    expected="bola.<operation>.read_only: true and a body", actual="no read_only declaration",
                    is_warning=True))
        return valid

    @staticmethod
    def _unknown_read_issue(path: str, decision: Dict[str, Any]) -> ConfigIssue:
        return ConfigIssue(
            path=path,
            message="The operation has no consistent read evidence (UNKNOWN): the scan refuses it unless the "
                    "operator authorizes it; it is reported as SKIPPED (safety_policy) and no request is sent",
            expected="an operationId with read evidence (without a write summary), or an explicit "
                     "authorization",
            actual=f"risk_class=UNKNOWN evidence={decision.get('evidence', 'unspecified')}",
            suggestion="After confirming the operation only reads, list it in read_authorizations, or pass "
                       "--authorize-unverified-reads for GET/HEAD operations; review the plan ('granttrace plan') first",
            is_warning=True,
        )

    @staticmethod
    def _read_only_policy_issue(path: str, risk: Dict[str, str]) -> ConfigIssue:
        return ConfigIssue(
            path=path,
            message="The read-only policy refuses this operation or a value filled into it; the scan reports it "
                    "as SKIPPED (safety_policy) and sends no request",
            expected="a read operation whose metadata and filled values name no state-changing action",
            actual=f"safety_signal={risk.get('safety_signal', 'unspecified')}",
            suggestion="Remove the entry or select other parameter values; review the operation with "
                       "'granttrace plan' before scanning a shared or production target",
            is_warning=True,
        )

    @classmethod
    def _validate_configured_readback_parameters(
        cls, config: Dict[str, Any], issues: List[ConfigIssue], seen: Set[Tuple[str, str]],
    ) -> None:
        readbacks = config.get("readbacks")
        if not isinstance(readbacks, dict):
            return
        for operation, mapping in readbacks.items():
            if not isinstance(mapping, dict):
                continue
            read_operation = f"{mapping.get('method')} {mapping.get('path')}"
            values, origins = cls._effective_parameter_values(config, read_operation, "visitor")
            extra_values = mapping.get("parameter_values")
            if isinstance(extra_values, dict):
                values.update(extra_values)
                origins.update({name: f"readbacks.{operation}.parameter_values.{name}" for name in extra_values})
            cls._check_parameter_schemas(mapping.get("parameters"), values, origins, issues, seen)

    @staticmethod
    def _check_spec_operation(
        operation: Any, path: str, operations: Dict[str, Dict[str, Any]], issues: List[ConfigIssue],
    ) -> None:
        valid, _, _, canonical, _ = parse_operation_key(operation)
        if valid and canonical not in operations:
            issues.append(ConfigIssue(
                path=path,
                message="Configured operation is not declared in the selected specification",
                expected="an exact METHOD /path operation in the selected specification",
                actual="operation absent from specification",
                suggestion="Correct the operation key or select the matching specification; unused entries are not applied",
            ))

    @staticmethod
    def _effective_parameter_values(
        config: Dict[str, Any], operation: str, role: str,
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        values: Dict[str, Any] = {}
        origins: Dict[str, str] = {}

        def add(source: Any, prefix: str) -> None:
            if isinstance(source, dict):
                values.update(source)
                origins.update({name: f"{prefix}.{name}" for name in source})

        configured = config.get("parameter_values")
        entry = configured.get(operation) if isinstance(configured, dict) else None
        if isinstance(entry, dict):
            add(entry.get("common"), f"parameter_values.{operation}.common")
            add(entry.get(role), f"parameter_values.{operation}.{role}")
            add({name: value for name, value in entry.items()
                 if name not in {"common", "owner", "visitor", "anonymous"}}, f"parameter_values.{operation}")
        identities = config.get("identities")
        identity = identities.get(role) if isinstance(identities, dict) else None
        if isinstance(identity, dict):
            add(identity.get("parameters"), f"identities.{role}.parameters")
        return values, origins

    @staticmethod
    def _check_parameter_schemas(
        parameters: Any, values: Dict[str, Any], origins: Dict[str, str], issues: List[ConfigIssue],
        seen: Set[Tuple[str, str]],
    ) -> None:
        if not isinstance(parameters, list):
            return
        for parameter in parameters:
            if not isinstance(parameter, dict) or parameter.get("in") not in {"path", "query", "header", "cookie"}:
                continue
            name = parameter.get("name")
            if not isinstance(name, str) or name not in values:
                continue
            schema = parameter.get("schema", SmartDataGenerator.parameter_schema(parameter))
            try:
                normalized = normalize_parameter_value({**parameter, "schema": schema}, values[name])
                valid = SmartDataGenerator.validate_schema_value(normalized, schema, request=False)
            except ParameterSerializationError:
                valid = False
            if valid:
                continue
            key = (origins[name], json.dumps(schema, default=str))
            if key in seen:
                continue
            seen.add(key)
            issues.append(ConfigIssue(
                path=origins[name],
                message="Configured parameter value does not satisfy its declared supported schema",
                expected="the parameter's JSON type and supported enum, bounds and structural constraints",
                actual="value omitted",
                suggestion="Use native JSON types or canonical scalar strings; correct invalid values or unsupported constraints",
            ))

    @classmethod
    def _extract_spec_auth_headers(
        cls, raw_spec: Optional[Dict[str, Any]], *, spec_path: Optional[str] = None, remote_ref_config: Optional[RemoteRefConfig] = None, offline: bool = True,
    ) -> Set[str]:
        return set(cls._extract_spec_auth(raw_spec, spec_path=spec_path, remote_ref_config=remote_ref_config,
                                          offline=offline).header_names)

    @classmethod
    def _extract_spec_auth(
        cls, raw_spec: Optional[Dict[str, Any]], *, spec_path: Optional[str] = None, remote_ref_config: Optional[RemoteRefConfig] = None, offline: bool = True,
        resolve_operations: bool = False,
    ) -> SpecAuth:
        """The credentials the specification's security schemes declare (granttrace.identity_auth).

        With resolve_operations (a shared header is authorized), also each resolved operation's
        requirement, which the shared-header rule checks.
        """
        if not isinstance(raw_spec, dict) and spec_path is None:
            return SpecAuth()
        try:
            if spec_path is not None:
                parser = OpenAPIParser(
                    spec_path,
                    remote_ref_config=remote_ref_config,
                    offline=offline,
                )
                schemes = parser.get_security_schemes()
                operations = cls._resolved_operations(parser) if resolve_operations else None
            else:
                # A mapping supplies no origin for external files. Internal refs
                # can still be resolved without guessing a local base directory.
                with tempfile.TemporaryDirectory(prefix="granttrace-auth-spec-") as directory:
                    source = Path(directory) / "openapi.json"
                    source.write_text(json.dumps(raw_spec, allow_nan=False), encoding="utf-8")
                    parser = OpenAPIParser(
                        str(source),
                        remote_ref_config=remote_ref_config,
                        offline=offline,
                    )
                    schemes = parser.get_security_schemes()
                    operations = cls._resolved_operations(parser) if resolve_operations else None
        except RemoteRefOfflineBlockedError:
            raise
        except (OSError, TypeError, ValueError, RuntimeError):
            raise ValueError("Security schemes could not be resolved safely from the selected specification") from None
        return SpecAuth.from_spec(schemes, parser.raw_spec, operations)

    @staticmethod
    def _resolved_operations(parser: OpenAPIParser) -> Optional[List[Dict[str, Any]]]:
        """The operations the scanner resolves (path-item references included), as the auditor reads them.

        None when they cannot be resolved: no shared header can then be authorized (fail closed).
        """
        try:
            return parser.get_endpoints()
        except Exception:  # noqa: BLE001 - any failure leaves the shared-header rule fail-closed
            return None
