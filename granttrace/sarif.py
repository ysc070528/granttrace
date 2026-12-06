"""SARIF 2.1.0 export of explicitly confirmed authorization findings.

The export deliberately contains operation metadata, not HTTP evidence. It
always applies the existing redaction helpers, including when another report
has opted in to sensitive evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
from ipaddress import ip_address
from pathlib import Path
from typing import Iterable, Mapping, Optional
from urllib.parse import quote, urlsplit, urlunsplit

from granttrace import __version__
from granttrace.bopla import confirmation_supported
from granttrace.evidence import sanitize_evidence, sanitize_operation_key, sanitize_text, sanitize_url
from granttrace.models import parse_operation_key


_RULE_HELP_URI = "https://github.com/ysc070528/granttrace/blob/main/docs/advanced.md#sarif-210"

_RULES: tuple[dict[str, object], ...] = (
    {
        "id": "GT-BOLA-001",
        "name": "BrokenObjectLevelAuthorization",
        "shortDescription": {"text": "Broken Object Level Authorization"},
        "fullDescription": {
            "text": "An identity accessed another identity's resource without the required authorization."
        },
        "help": {
            "text": "Validate the requesting identity's authorization for each resource before returning its data."
        },
        "helpUri": _RULE_HELP_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "authorization", "CWE-639"], "security-severity": "8.2"},
    },
    {
        "id": "GT-MASS-001",
        "name": "MassAssignment",
        "shortDescription": {"text": "Mass Assignment"},
        "fullDescription": {
            "text": "An unauthorized property change was confirmed by readback checked against independently authoritative state."
        },
        "help": {
            "text": "Explicitly allow writable fields and authorize each change before persisting it."
        },
        "helpUri": _RULE_HELP_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "mass-assignment", "CWE-915"], "security-severity": "8.8"},
    },
    {
        "id": "GT-AUTH-001",
        "name": "BrokenAuthentication",
        "shortDescription": {"text": "Broken Authentication"},
        "fullDescription": {
            "text": "An authenticated operation exposed explicitly configured Owner-private values to Anonymous, with a valid Owner baseline."
        },
        "help": {
            "text": "Enforce authentication checks and reject unauthenticated requests with HTTP 401/403."
        },
        "helpUri": _RULE_HELP_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "authentication", "CWE-306"], "security-severity": "8.2"},
    },
    {
        "id": "GT-BFLA-001",
        "name": "BrokenFunctionLevelAuthorization",
        "shortDescription": {"text": "Broken Function Level Authorization"},
        "fullDescription": {
            "text": "An identity lacking the explicitly required role received configured protected Owner data, with privileged and anonymous-denial baselines."
        },
        "help": {
            "text": "Enforce strict role-based access control (RBAC) on administrative endpoints and reject unauthorized users with HTTP 403."
        },
        "helpUri": _RULE_HELP_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": ["security", "authorization", "privilege-escalation", "CWE-285"],
            "security-severity": "8.2",
        },
    },
)


_BOPLA_RULE: dict[str, object] = {
    "id": "GT-BOPLA-001", "name": "BrokenObjectPropertyLevelAuthorization",
    "shortDescription": {"text": "Broken Object Property Level Authorization"},
    "fullDescription": {
        "text": "A complete response exposed an explicitly forbidden field's identifiable Owner-private value on the bound resource."
    },
    "help": {
        "text": "Enforce field-level read permissions even when the object is public or shared."
    },
    "helpUri": _RULE_HELP_URI,
    "defaultConfiguration": {"level": "error"},
    "properties": {"tags": ["security", "authorization", "CWE-200"], "security-severity": "7.5"},
}

_CHECK_RULES = {
    "BOLA": (0, "GT-BOLA-001", "CWE-639", "Confirmed broken object level authorization"),
    "MASS_ASSIGNMENT": (1, "GT-MASS-001", "CWE-915", "Confirmed mass assignment"),
    "BROKEN_AUTH": (2, "GT-AUTH-001", "CWE-306", "Confirmed broken authentication"),
    "BFLA": (3, "GT-BFLA-001", "CWE-285", "Confirmed broken function level authorization"),
    "BOPLA": (4, "GT-BOPLA-001", "CWE-200", "Confirmed broken object property level authorization"),
    # A role matrix violation is function-level authorization with an explicit role.
    "RBAC": (3, "GT-BFLA-001", "CWE-285", "Confirmed role-based function level authorization violation"),
    # Confirmed only on top of a confirmed object-level decision; see the auditor.
    "BOPLA_EXPOSURE": (4, "GT-BOPLA-001", "CWE-200", "Confirmed sensitive property exposure"),
}
_PROPERTY_CHECKS = frozenset({"BOPLA", "BOPLA_EXPOSURE"})


def _safe_endpoint(value: object, secret_values: tuple[str, ...]) -> Optional[str]:
    valid, method, path, _, _ = parse_operation_key(value)
    if not valid:
        return None
    # The operation-template boundary of the JSON report: URL-aware, so encoded
    # credentials are redacted as in HTTP evidence, and short configured values
    # only replace whole path segments instead of corrupting the template.
    safe = sanitize_operation_key(f"{method} {path}", secret_values)
    return safe if isinstance(safe, str) else None


def _safe_spec_uri(spec_path: Optional[str], secret_values: tuple[str, ...]) -> Optional[str]:
    """Locate the actual specification inside the current workspace only."""
    if not isinstance(spec_path, str) or not spec_path or re.search(r"[\x00-\x1f\x7f]", spec_path):
        return None
    try:
        root = Path.cwd().resolve(strict=True)
        source = Path(spec_path)
        if not source.is_absolute():
            source = root / source
        source = source.resolve(strict=True)
        if not source.is_file():
            return None
        # Resolve before containment checking so an outward symlink cannot
        # turn a workspace-relative URI into a reference to a private file.
        relative = source.relative_to(root).as_posix()
        if re.search(r"[\\\x00-\x1f\x7f]", relative):
            return None
        uri = quote(relative, safe="/")
        if (sanitize_text(relative, secret_values=secret_values) != relative
                or sanitize_text(uri, secret_values=secret_values) != uri):
            return None
        # Preserve literal filename delimiters while letting the existing
        # URL sanitizer inspect any encoded credential already in the name.
        privacy_uri = quote(relative, safe="/%")
        safe_evidence = sanitize_evidence({"endpoint_url": privacy_uri}, secret_values=secret_values)
        safe_uri = safe_evidence.get("endpoint_url") if isinstance(safe_evidence, dict) else None
        if not isinstance(safe_uri, str) or safe_uri != privacy_uri:
            return None
        return uri
    except (OSError, ValueError, RuntimeError, UnicodeError):
        return None


def _safe_origin(target_url: str, secret_values: tuple[str, ...]) -> Optional[str]:
    # Origin alone is sufficient context; resource IDs, query values, fragments
    # and credentials embedded in the target URL never cross this boundary.
    if re.search(r"[\s\\\x00-\x1f\x7f]", target_url):
        return None
    try:
        parts = urlsplit(target_url)
        authority = parts.netloc.rsplit("@", 1)[-1]
        # urlsplit.hostname normalizes case. Check the original authority
        # first so normalization cannot hide an exact known credential.
        if sanitize_text(authority, secret_values=secret_values) != authority:
            return None
        host = parts.hostname
        port = parts.port
        if parts.scheme not in {"http", "https"} or not host:
            return None
        try:
            address = ip_address(host)
            host = f"[{address}]" if address.version == 6 else str(address)
        except ValueError:
            if not re.fullmatch(
                r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?", host,
            ):
                return None
        netloc = host if port is None else f"{host}:{port}"
        origin = urlunsplit((parts.scheme, netloc, "", "", ""))
        safe = sanitize_text(sanitize_url(origin), secret_values=secret_values)
        # A redacted hostname is useful neither as an origin nor as an API
        # location. Omit it rather than serializing a malformed URI.
        return origin if safe == origin else None
    except (ValueError, UnicodeError):
        return None


class SarifReportGenerator:
    """Write confirmed audit results without changing their verdicts."""

    @staticmethod
    def generate(
        results: Iterable[Mapping[str, object]],
        target_url: str,
        output_path: str,
        secret_values: Iterable[str] = (),
        *,
        spec_path: Optional[str] = None,
    ) -> None:
        results = list(results)
        secrets = tuple(secret_values)
        rules = (*_RULES, _BOPLA_RULE) if any(
            isinstance(item.get("check"), str) and item.get("check") in _PROPERTY_CHECKS for item in results) else _RULES
        target = _safe_origin(target_url, secrets)
        spec_uri = _safe_spec_uri(spec_path, secrets)
        sarif_results: list[dict[str, object]] = []
        for result in results:
            check = result.get("check")
            if result.get("verdict") != "CONFIRMED" or not isinstance(check, str) or check not in _CHECK_RULES:
                continue
            evidence = result.get("evidence")
            evidence = evidence if isinstance(evidence, Mapping) else {}
            decision = evidence.get("decision_evidence")
            decision = decision if isinstance(decision, Mapping) else {}
            if evidence.get("duplicate_of") or (check == "BOPLA" and not confirmation_supported(decision)):
                continue
            index, rule_id, cwe, message = _CHECK_RULES[check]
            properties: dict[str, object] = {
                "check": check, "cwe": cwe, "granttraceVerdict": "CONFIRMED",
            }
            if check == "BOPLA":
                for source, destination in (("policy_id", "policyId"), ("context_id", "contextId"),
                                            ("rule_id", "ruleId"), ("field_path", "fieldPath"),
                                            ("subject_identity", "subjectIdentity")):
                    value = decision.get(source)
                    if isinstance(value, str):
                        properties[destination] = sanitize_text(value, secret_values=secrets)
            endpoint = _safe_endpoint(result.get("endpoint"), secrets)
            if endpoint is not None:
                properties["endpoint"] = endpoint
                message += f" at {endpoint}"
            if target is not None:
                properties["target"] = target
            fingerprint_payload = json.dumps(
                [
                    rule_id,
                    check,
                    properties.get("endpoint", ""),
                    properties.get("fieldPath", ""),
                    properties.get("ruleId", ""),
                ],
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
            fingerprint = hashlib.sha256(fingerprint_payload).hexdigest()
            sarif_result: dict[str, object] = {
                "ruleId": rule_id, "ruleIndex": index, "level": "error",
                "message": {"text": message + "."},
                "partialFingerprints": {"granttraceFindingKey/v1": fingerprint},
                "properties": properties,
            }
            if spec_uri is not None:
                sarif_result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": spec_uri}}}]
            sarif_results.append(sarif_result)
        report = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "GrantTrace", "version": __version__,
                    "informationUri": "https://github.com/ysc070528/granttrace", "rules": rules,
                }},
                "results": sarif_results,
            }],
        }
        with Path(output_path).open("w", encoding="utf-8") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
