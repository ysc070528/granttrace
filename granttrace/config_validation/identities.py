"""Validation of the identities section: credentials, ids and their isolation."""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Set

from granttrace.config_validation.base import ConfigIssue, ValidationSummary, ValidatorBase
from granttrace.evidence import safe_diagnostic_value
from granttrace.identity_auth import SpecAuth, isolation_problems
from granttrace.scan_safety import method_override_risk, read_only_body_risk

# Identity and role headers are sent with every request, reads included.
METHOD_OVERRIDE_MESSAGE = ("Header overrides the HTTP method to one that can change state; it would be "
                           "sent with every read request of this identity")
_HEADER_NAME_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")


def _has_control_chars(value: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in value)


def _fits_in_header(value: str) -> bool:
    """HTTP/1.1 header fields are sent as ISO-8859-1; a value with any other character is never sent."""
    return all(ord(c) < 256 for c in value)


def _unsendable_header_issue(path: str, subject: str) -> ConfigIssue:
    return ConfigIssue(
        path=path,
        message=f"{subject} contains characters that an HTTP header cannot carry; requests with it would fail",
        expected="ISO-8859-1 characters, normally plain ASCII",
        actual="[VALUE REDACTED]",
        suggestion="Look for a leftover placeholder, a full-width character or a typographic quote in the value",
    )


class IdentityChecks(ValidatorBase):
    """Owner, visitor and anonymous identities and their authentication material."""

    @classmethod
    def _validate_identities_section(
        cls,
        identities: Any,
        issues: List[ConfigIssue],
        summary: ValidationSummary,
        spec_auth_names: Optional[Set[str]] = None,
        spec_auth: Optional[SpecAuth] = None,
        shared_gateway_headers: Iterable[str] = (),
    ) -> None:
        if not isinstance(identities, dict):
            issues.append(
                ConfigIssue(
                    path="identities",
                    message="'identities' must be an object containing 'owner', 'visitor', and 'anonymous'",
                    expected="dict / JSON object",
                    actual=safe_diagnostic_value(identities),
                )
            )
            return

        expected_identities = {"owner", "visitor", "anonymous"}
        missing_required = expected_identities - set(identities)
        if missing_required:
            issues.append(
                ConfigIssue(
                    path="identities",
                    message=f"Missing required identity roles: {sorted(missing_required)}",
                    expected="all of ['anonymous', 'owner', 'visitor']",
                    actual=f"present: {sorted(str(k) for k in identities.keys())}",
                    suggestion="Ensure 'owner', 'visitor', and 'anonymous' are all defined in 'identities'",
                )
            )

        for identity_name, identity_data in identities.items():
            if identity_name == "roles":
                if not isinstance(identity_data, dict):
                    issues.append(
                        ConfigIssue(
                            path="identities.roles",
                            message="'identities.roles' must be an object of roles",
                            expected="dict / JSON object",
                            actual=safe_diagnostic_value(identity_data),
                        )
                    )
                else:
                    for role_name, role_info in identity_data.items():
                        if not isinstance(role_info, dict):
                            issues.append(
                                ConfigIssue(
                                    path=f"identities.roles.{role_name}",
                                    message=f"Role '{role_name}' must be an object",
                                    expected="dict / JSON object",
                                    actual=safe_diagnostic_value(role_info),
                                )
                            )
                        else:
                            cls._validate_single_role(role_name, role_info, issues)
                continue
            if identity_name not in expected_identities:
                closest = cls._find_closest_match(str(identity_name), sorted(expected_identities))
                suggestion = f"Did you mean '{closest}'?" if closest else None
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}",
                        message=f"Unrecognized identity role '{identity_name}'",
                        expected="one of ['owner', 'visitor', 'anonymous']",
                        actual=safe_diagnostic_value(identity_name),
                        suggestion=suggestion,
                    )
                )
                continue

            if not isinstance(identity_data, dict):
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}",
                        message=f"Identity '{identity_name}' must be an object",
                        expected="dict / JSON object",
                        actual=safe_diagnostic_value(identity_data),
                    )
                )
                continue

            summary.identities_count += 1
            cls._validate_single_identity(identity_name, identity_data, issues)

        # Collect all custom auth header names across all identities
        all_custom_names: Set[str] = set()
        if isinstance(identities, dict):
            for id_data in identities.values():
                if isinstance(id_data, dict) and isinstance(id_data.get("auth_header_names"), list):
                    for n in id_data["auth_header_names"]:
                        if isinstance(n, str) and n.strip():
                            all_custom_names.add(n.strip().lower())

        # Cross-identity effective authentication verification
        if spec_auth is None:
            spec_auth = SpecAuth(header_names=frozenset(name.lower() for name in spec_auth_names or ()))
        if all(k in identities and isinstance(identities[k], dict) for k in ("owner", "visitor", "anonymous")):
            cls._validate_identity_authentication_integrity(
                identities, issues, custom_names=all_custom_names, spec_auth=spec_auth,
                shared_gateway_headers=shared_gateway_headers,
            )

    RESERVED_ROLE_NAMES = frozenset({"owner", "visitor", "anonymous", "roles"})

    @classmethod
    def _validate_single_role(
        cls,
        role_name: str,
        role_info: Dict[str, Any],
        issues: List[ConfigIssue],
    ) -> None:
        if not isinstance(role_name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]+", role_name):
            issues.append(
                ConfigIssue(
                    path=f"identities.roles.{role_name}",
                    message=f"Role name '{role_name}' must be an alphanumeric identifier",
                    expected="string matching '^[a-zA-Z0-9_.-]+$'",
                    actual=safe_diagnostic_value(role_name),
                )
            )
        elif role_name.lower() in cls.RESERVED_ROLE_NAMES:
            # identity_headers() resolves built-in identities first, so a role
            # with one of these names would silently send another identity's credentials.
            issues.append(
                ConfigIssue(
                    path=f"identities.roles.{role_name}",
                    message=f"Role name '{role_name}' collides with a built-in identity name",
                    expected=f"a name other than {sorted(cls.RESERVED_ROLE_NAMES)}",
                    actual=safe_diagnostic_value(role_name),
                )
            )

        for key in role_info.keys():
            if key not in cls.KNOWN_ROLE_KEYS:
                closest = cls._find_closest_match(str(key), sorted(cls.KNOWN_ROLE_KEYS))
                suggestion = f"Did you mean '{closest}'?" if closest else None
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.{key}",
                        message=f"Unrecognized field '{key}' in role '{role_name}'",
                        expected=f"one of {sorted(cls.KNOWN_ROLE_KEYS)}",
                        actual=safe_diagnostic_value(key),
                        suggestion=suggestion,
                    )
                )

        # id
        role_id = role_info.get("id")
        if role_id is not None:
            if isinstance(role_id, bool) or not isinstance(role_id, (str, int)):
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.id",
                        message="Role id must be a string, integer, or null",
                        expected="string, integer, or null",
                        actual=safe_diagnostic_value(role_id),
                    )
                )
            elif isinstance(role_id, str) and _has_control_chars(role_id):
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.id",
                        message="Role id must not contain line breaks or control characters",
                        expected="clean identifier string",
                        actual=safe_diagnostic_value(role_id),
                    )
                )

        # token
        token = role_info.get("token")
        if token is not None:
            if not isinstance(token, str):
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.token",
                        message="Role token must be a string or null",
                        expected="string or null",
                        actual=safe_diagnostic_value(token),
                    )
                )
            elif _has_control_chars(token):
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.token",
                        message="Role token must not contain line breaks or control characters",
                        expected="single-line clean string",
                        actual="<token string with line breaks/control chars>",
                    )
                )
            elif not _fits_in_header(token):
                issues.append(_unsendable_header_issue(f"identities.roles.{role_name}.token", "Role token"))

        # logical role override
        logical_role = role_info.get("role")
        if logical_role is not None:
            if not isinstance(logical_role, str) or not logical_role.strip():
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.role",
                        message="Role designation must be a non-empty string or null",
                        expected="non-empty string or null",
                        actual=safe_diagnostic_value(logical_role),
                    )
                )
            elif _has_control_chars(logical_role):
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.role",
                        message="Role designation must not contain line breaks or control characters",
                        expected="single-line clean string",
                        actual=safe_diagnostic_value(logical_role),
                    )
                )

        # headers
        headers = role_info.get("headers")
        if headers is not None:
            if not isinstance(headers, dict):
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.headers",
                        message=f"Headers for role '{role_name}' must be an object",
                        expected="dict / JSON object",
                        actual=safe_diagnostic_value(headers),
                    )
                )
            else:
                seen_headers: Set[str] = set()
                for h_key, h_val in headers.items():
                    norm_h = str(h_key).strip().lower()
                    if norm_h in seen_headers:
                        issues.append(
                            ConfigIssue(
                                path=f"identities.roles.{role_name}.headers.{h_key}",
                                message=f"Duplicate case-insensitive header '{norm_h}'",
                                expected="unique case-insensitive header names",
                                actual=safe_diagnostic_value(h_key),
                            )
                        )
                    seen_headers.add(norm_h)

                    if not isinstance(h_val, str):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.roles.{role_name}.headers.{h_key}",
                                message=f"Header value for '{h_key}' must be a string",
                                expected="string",
                                actual=safe_diagnostic_value(h_val),
                            )
                        )
                    elif _has_control_chars(str(h_key) + str(h_val)):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.roles.{role_name}.headers.{h_key}",
                                message="Role header names and values must not contain line breaks or control characters",
                                expected="single-line header key/value",
                                actual=f"{safe_diagnostic_value(h_key)}: [VALUE WITH LINEBREAKS REDACTED]",
                            )
                        )
                    elif not isinstance(h_key, str) or not _HEADER_NAME_TOKEN.fullmatch(h_key):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.roles.{role_name}.headers.{h_key}",
                                message="Role header name must be a valid RFC 9110 HTTP token",
                                expected="RFC 9110 header field-name token",
                                actual=safe_diagnostic_value(h_key),
                            )
                        )
                    elif not _fits_in_header(h_val):
                        issues.append(_unsendable_header_issue(
                            f"identities.roles.{role_name}.headers.{h_key}", "Role header value"))
                    elif method_override_risk(h_key, h_val):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.roles.{role_name}.headers.{h_key}",
                                message=METHOD_OVERRIDE_MESSAGE,
                                expected="no method override, or GET / HEAD",
                                actual=f"{safe_diagnostic_value(h_key)}: [VALUE REDACTED]",
                            )
                        )

        # parameters
        parameters = role_info.get("parameters")
        if parameters is not None:
            if not isinstance(parameters, dict):
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.parameters",
                        message="Role parameters must be an object",
                        expected="dict / JSON object",
                        actual=safe_diagnostic_value(parameters),
                    )
                )
            else:
                for p_k in parameters.keys():
                    if not isinstance(p_k, str) or not p_k.strip() or _has_control_chars(p_k):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.roles.{role_name}.parameters",
                                message="Parameter names must be non-empty strings without control characters",
                                expected="non-empty string key",
                                actual=safe_diagnostic_value(p_k),
                            )
                        )

        # body
        if "body" in role_info:
            body_val = role_info["body"]
            if not isinstance(body_val, (dict, list, str, int, float, bool)) and body_val is not None:
                issues.append(
                    ConfigIssue(
                        path=f"identities.roles.{role_name}.body",
                        message=f"Role body for '{role_name}' must be JSON-serializable",
                        expected="JSON-serializable value",
                        actual=safe_diagnostic_value(body_val),
                    )
                )
            else:
                # A role body replaces the Owner body on read-only POST role
                # probes, so it must not ask for a write either.
                risk = read_only_body_risk(body_val)
                if risk:
                    issues.append(
                        ConfigIssue(
                            path=f"identities.roles.{role_name}.body",
                            message=risk["safety_reason"].replace("; no request was sent", "")
                            + "; role bodies are sent only to read-only POST operations",
                            expected="a body that only selects or filters the data to read",
                            actual="state-changing request body (value not shown)",
                        )
                    )

    @classmethod
    def _validate_single_identity(
        cls,
        identity_name: str,
        identity: Dict[str, Any],
        issues: List[ConfigIssue],
    ) -> None:
        for key in identity.keys():
            if key not in cls.KNOWN_IDENTITY_KEYS:
                closest = cls._find_closest_match(str(key), sorted(cls.KNOWN_IDENTITY_KEYS))
                suggestion = f"Did you mean '{closest}'?" if closest else None
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}.{key}",
                        message=f"Unrecognized field '{key}' in identity '{identity_name}'",
                        expected=f"one of {sorted(cls.KNOWN_IDENTITY_KEYS)}",
                        actual=safe_diagnostic_value(key),
                        suggestion=suggestion,
                    )
                )

        # token
        token = identity.get("token")
        if token is not None:
            if not isinstance(token, str):
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}.token",
                        message="Identity token must be a string or null",
                        expected="string or null",
                        actual=safe_diagnostic_value(token),
                    )
                )
            elif _has_control_chars(token):
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}.token",
                        message="Identity token must not contain line breaks or control characters",
                        expected="single-line clean string",
                        # Do NOT leak token value!
                        actual="<token string with line breaks/control chars>",
                    )
                )
            elif not _fits_in_header(token):
                issues.append(_unsendable_header_issue(f"identities.{identity_name}.token", "Identity token"))

        # id
        ident_id = identity.get("id")
        if ident_id is not None:
            if isinstance(ident_id, bool) or not isinstance(ident_id, (str, int)):
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}.id",
                        message="Identity id must be a string, integer, or null",
                        expected="string, integer, or null",
                        actual=safe_diagnostic_value(ident_id),
                    )
                )
            elif isinstance(ident_id, str) and _has_control_chars(ident_id):
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}.id",
                        message="Identity id must not contain line breaks or control characters",
                        expected="clean identifier string",
                        actual=safe_diagnostic_value(ident_id),
                    )
                )

        # headers
        headers = identity.get("headers")
        if headers is not None:
            if not isinstance(headers, dict):
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}.headers",
                        message=f"Headers for '{identity_name}' must be an object",
                        expected="dict / JSON object",
                        actual=safe_diagnostic_value(headers),
                    )
                )
            else:
                seen_headers: Set[str] = set()
                for h_key, h_val in headers.items():
                    norm_h = str(h_key).strip().lower()
                    if norm_h in seen_headers:
                        issues.append(
                            ConfigIssue(
                                path=f"identities.{identity_name}.headers.{h_key}",
                                message=f"Duplicate case-insensitive header '{norm_h}'",
                                expected="unique case-insensitive header names",
                                actual=safe_diagnostic_value(h_key),
                            )
                        )
                    seen_headers.add(norm_h)

                    if not isinstance(h_val, str):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.{identity_name}.headers.{h_key}",
                                message=f"Header value for '{h_key}' must be a string",
                                expected="string",
                                actual=safe_diagnostic_value(h_val),
                            )
                        )
                    elif _has_control_chars(str(h_key) + str(h_val)):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.{identity_name}.headers.{h_key}",
                                message="Identity header names and values must not contain line breaks or control characters",
                                expected="single-line header key/value",
                                actual=f"{safe_diagnostic_value(h_key)}: [VALUE WITH LINEBREAKS REDACTED]",
                            )
                        )
                    elif not isinstance(h_key, str) or not _HEADER_NAME_TOKEN.fullmatch(h_key):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.{identity_name}.headers.{h_key}",
                                message="Identity header name must be a valid RFC 9110 HTTP token",
                                expected="RFC 9110 header field-name token",
                                actual=safe_diagnostic_value(h_key),
                            )
                        )
                    elif not _fits_in_header(h_val):
                        issues.append(_unsendable_header_issue(
                            f"identities.{identity_name}.headers.{h_key}", "Identity header value"))
                    elif method_override_risk(h_key, h_val):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.{identity_name}.headers.{h_key}",
                                message=METHOD_OVERRIDE_MESSAGE,
                                expected="no method override, or GET / HEAD",
                                actual=f"{safe_diagnostic_value(h_key)}: [VALUE REDACTED]",
                            )
                        )

        # parameters
        parameters = identity.get("parameters")
        if parameters is not None:
            if not isinstance(parameters, dict):
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}.parameters",
                        message="Identity parameters must be an object",
                        expected="dict / JSON object",
                        actual=safe_diagnostic_value(parameters),
                    )
                )
            else:
                for p_k in parameters.keys():
                    if not isinstance(p_k, str) or not p_k.strip() or _has_control_chars(p_k):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.{identity_name}.parameters",
                                message="Parameter names must be non-empty strings",
                                expected="non-empty string key",
                                actual=safe_diagnostic_value(p_k),
                            )
                        )

        # auth_header_names
        auth_names = identity.get("auth_header_names")
        if auth_names is not None:
            if not isinstance(auth_names, list) or any(not isinstance(k, str) or not k.strip() for k in auth_names):
                issues.append(
                    ConfigIssue(
                        path=f"identities.{identity_name}.auth_header_names",
                        message="auth_header_names must be a list of non-empty header name strings",
                        expected="list of non-empty strings",
                        actual=safe_diagnostic_value(auth_names),
                    )
                )
            else:
                for k in auth_names:
                    if _has_control_chars(k):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.{identity_name}.auth_header_names",
                                message="Header names in auth_header_names must not contain line breaks or control characters",
                                expected="clean header name",
                                actual=safe_diagnostic_value(k),
                            )
                        )
                    elif not _HEADER_NAME_TOKEN.fullmatch(k):
                        issues.append(
                            ConfigIssue(
                                path=f"identities.{identity_name}.auth_header_names",
                                message="Header names in auth_header_names must be valid RFC 9110 HTTP tokens",
                                expected="RFC 9110 header field-name token",
                                actual=safe_diagnostic_value(k),
                            )
                        )

    @classmethod
    def _validate_identity_authentication_integrity(
        cls,
        identities: Dict[str, Any],
        issues: List[ConfigIssue],
        custom_names: Optional[Iterable[str]] = None,
        spec_auth: Optional[SpecAuth] = None,
        shared_gateway_headers: Iterable[str] = (),
    ) -> None:
        """The identity credential rules the auditor applies at construction and to each request."""
        spec = spec_auth or SpecAuth()
        custom = [str(name) for name in custom_names or () if isinstance(name, str)]

        def is_auth_header(name: str) -> bool:
            return cls.is_auth_header(name, custom, spec.header_names)

        for problem in isolation_problems(identities, spec, is_auth_header, custom, shared_gateway_headers):
            issues.append(ConfigIssue(
                path=problem.path,
                message=problem.message,
                expected="distinct, non-empty authentication credentials for each identity and none for anonymous",
                actual=problem.actual or "value omitted",
            ))

        # Anonymous structure constraints
        anon = identities.get("anonymous", {})
        if isinstance(anon, dict):
            if anon.get("id") is not None:
                issues.append(
                    ConfigIssue(
                        path="identities.anonymous.id",
                        message="Anonymous identity id must be null",
                        expected="null",
                        actual=safe_diagnostic_value(anon.get("id")),
                    )
                )
            if anon.get("token") is not None:
                issues.append(
                    ConfigIssue(
                        path="identities.anonymous.token",
                        message="Anonymous identity token must be null",
                        expected="null",
                        actual="[TOKEN PRESENT REDACTED]",
                    )
                )
            if anon.get("headers"):
                issues.append(
                    ConfigIssue(
                        path="identities.anonymous.headers",
                        message="Anonymous identity headers must be empty",
                        expected="empty object",
                        actual=f"{len(anon['headers'])} header(s) configured",
                    )
                )

    @classmethod
    def _validate_parameter_value_credentials(
        cls,
        parameter_values: Any,
        identities: Any,
        spec_auth: SpecAuth,
        issues: List[ConfigIssue],
    ) -> None:
        """Credentials the specification declares do not belong to Anonymous or to shared values.

        Anonymous requests omit them, and a session cookie is one identity's
        credential: a common or operation-wide value would be sent by every
        identity, or not at all.
        """
        if not isinstance(parameter_values, dict):
            return
        custom = {str(name).strip().lower() for identity in (identities.values() if isinstance(identities, dict) else ())
                  if isinstance(identity, dict) and isinstance(identity.get("auth_header_names"), list)
                  for name in identity["auth_header_names"] if isinstance(name, str)}
        declared = set(spec_auth.header_names) | custom

        def credential(name: Any, cookies_only: bool) -> bool:
            lowered = str(name).strip().lower()
            return lowered in spec_auth.cookie_names or (not cookies_only and lowered in declared)

        for operation, entry in parameter_values.items():
            if not isinstance(entry, dict):
                continue
            scopes = [("anonymous", entry.get("anonymous"), False), ("common", entry.get("common"), True)]
            scopes.append(("", {name: value for name, value in entry.items()
                                if name not in {"common", "owner", "visitor", "anonymous"}}, True))
            for scope, values, cookies_only in scopes:
                if not isinstance(values, dict):
                    continue
                for name in values:
                    if not credential(name, cookies_only):
                        continue
                    path = ".".join(part for part in ("parameter_values", str(operation), scope, str(name)) if part)
                    issues.append(ConfigIssue(
                        path=path,
                        message=("Anonymous requests never send authentication credentials; remove this value"
                                 if scope == "anonymous" else
                                 "A session cookie is one identity's credential; configure it per identity under "
                                 "identities.*.parameters, not as a value shared by every identity"),
                        expected="no credential" if scope == "anonymous" else "an identity-specific session cookie",
                        actual="credential value (redacted)",
                    ))
