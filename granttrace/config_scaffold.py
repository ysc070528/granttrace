"""Create deliberately incomplete, offline configuration drafts from OpenAPI.

A contract describes request shapes, not resource ownership, authorization
policy, or read-after-write guarantees. Those decisions remain explicit user
inputs; a draft must never silently become a runnable scan configuration.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import AbstractSet, Any, Dict, List, Optional, Tuple

from granttrace.config_validator import ConfigValidator
from granttrace.parser import OpenAPIParser
from granttrace.scan_safety import read_decision


DRAFT_KEY = "_granttrace_draft"
INPUT_PREFIX = "__GRANTTRACE_INPUT__:"
WRITE_METHODS = ("PATCH", "PUT")
# Resource parameters belong to the identity that owns the resource; header and
# cookie values are sent by whichever identity makes the request.
RESOURCE_IDENTITIES = ("owner", "visitor")
REQUESTERS = ("owner", "visitor", "anonymous")
# The scanner ignores these header declarations (RequestBuilderMixin._header_parameter).
IGNORED_HEADERS = frozenset({"authorization", "accept", "content-type"})

# Lower-case header, cookie and query names of the specification's API-key
# schemes; None when the security schemes cannot be resolved.
AuthNames = Optional[Tuple[AbstractSet[str], AbstractSet[str], AbstractSet[str]]]
NO_SPEC_AUTH: AuthNames = (frozenset(), frozenset(), frozenset())


def _input(label: str) -> str:
    return INPUT_PREFIX + label


def config_needs_input(config: Any) -> bool:
    """Reject draft markers and unresolved placeholders without printing values."""
    if isinstance(config, dict) and DRAFT_KEY in config:
        return True
    pending = [config]
    seen = set()
    while pending:
        value = pending.pop()
        if isinstance(value, str) and value.startswith(INPUT_PREFIX):
            return True
        if isinstance(value, (dict, list)):
            if id(value) in seen:
                continue
            seen.add(id(value))
            if isinstance(value, dict):
                pending.extend(value.keys())
                pending.extend(value.values())
            else:
                pending.extend(value)
    return False


def _spec_auth_names(parser: OpenAPIParser) -> AuthNames:
    """Return the header, cookie and query names of the specification's API-key schemes."""
    try:
        schemes = parser.get_security_schemes()
    except (TypeError, ValueError, RuntimeError):
        return None
    names: Dict[str, set] = {"header": set(), "cookie": set(), "query": set()}
    for scheme in schemes.values():
        if isinstance(scheme, dict) and scheme.get("in") in names and isinstance(scheme.get("name"), str):
            names[scheme["in"]].add(scheme["name"].lower())
    return frozenset(names["header"]), frozenset(names["cookie"]), frozenset(names["query"])


def _session_cookies(parser: OpenAPIParser, endpoints: List[Dict[str, Any]]) -> Dict[str, str]:
    """Security scheme name -> cookie name of each apiKey cookie scheme a security requirement uses."""
    try:
        schemes = parser.get_security_schemes()
    except (TypeError, ValueError, RuntimeError):
        return {}
    required = {name for endpoint in endpoints for requirement in endpoint.get("security") or []
                if isinstance(requirement, dict) for name in requirement}
    return {name: scheme["name"].strip() for name, scheme in schemes.items()
            if name in required and isinstance(scheme, dict) and scheme.get("in") == "cookie"
            and isinstance(scheme.get("name"), str) and scheme["name"].strip()}


def _is_query_credential(name: str, auth: AuthNames) -> bool:
    """Mirror RequestBuilderMixin._is_auth_query_parameter."""
    lowered = name.lower()
    return lowered in ConfigValidator.STANDARD_AUTH_QUERY_PARAMETERS or (auth is not None and lowered in auth[2])


def _request_value_review(
    parameter: Dict[str, Any], name: str, location: str, schema: Dict[str, Any], operation: str,
    auth: AuthNames, swagger2: bool,
) -> Tuple[str, str]:
    """Decide where a GET header or cookie value is drafted, and say why.

    Returns the draft target ("" when nothing is drafted) and the review note.
    Mirrors RequestBuilderMixin: it ignores some header declarations, sends a
    declared authentication header only from both owner's and visitor's
    identity headers, takes an authentication cookie only from the requesting
    identity, and refuses unsupported cookie forms. Optional values, including
    authentication ones, are left out like optional query parameters.
    """
    if auth is None:
        return "", (
            "The specification's security schemes could not be resolved, so authentication headers and "
            "cookies cannot be told apart from business ones; nothing was drafted. Fix the security schemes, "
            "or add business values under parameter_values and authentication under identities.*.headers."
        )
    auth_headers, auth_cookies, _ = auth
    lowered = name.lower()
    if location == "header" and lowered in IGNORED_HEADERS:
        return "", (
            "GrantTrace ignores this header declaration: media types come from the operation and "
            "authentication from identities.*.headers. Nothing to configure here."
        )
    if location == "header" and ConfigValidator.is_auth_header(name, spec_auth_names=auth_headers):
        if parameter.get("required") is not True:
            return "", (
                "Optional authentication header: not drafted. When a test needs it, configure it for both owner "
                "and visitor under identities.*.headers, never in parameter_values; configuring it for only one "
                "of them refuses the check. Anonymous requests omit it."
            )
        return "identity_headers", (
            "Authentication header: drafted for owner and visitor under identities.*.headers, which are sent "
            "with every request; never put it in parameter_values. Anonymous requests omit it."
        )
    if location == "cookie" and (
        lowered in auth_cookies
        or any(word in lowered.replace("-", "_") for word in ConfigValidator.STANDARD_AUTH_COOKIE_WORDS)
    ):
        if parameter.get("required") is not True:
            return "", (
                "Optional authentication cookie: not drafted. When a test needs it, give owner and visitor "
                "different identity-specific values under identities.*.parameters; never use common. "
                "Anonymous requests omit it."
            )
        if lowered in auth_cookies:
            return "identity_parameters", (
                "Session cookie of a security scheme: drafted for owner and visitor under identities.*.parameters "
                "and sent with every request of that identity. Values must be identity-specific and differ "
                "between owner and visitor; give every role its own under identities.roles.<role>.parameters; "
                "never use common. Anonymous requests omit it."
            )
        return "identity_parameters", (
            "Authentication cookie: drafted for owner and visitor under identities.*.parameters. Values must "
            "be identity-specific and differ between owner and visitor; never use common. Anonymous requests "
            "omit it. No security scheme declares it, so it is sent only with operations that declare it and "
            "does not count as the identity's authentication."
        )
    if "content" in parameter:
        return "", (
            "Parameters described with content are not supported; the check is INCONCLUSIVE before any request."
        )
    if location == "cookie" and (
        swagger2 or parameter.get("style") == "cookie" or schema.get("type") in {"array", "object"}
    ):
        return "", (
            "Cookie arrays and objects, style: cookie and Swagger 2 cookies are not supported; the check is "
            "INCONCLUSIVE before any request."
        )
    if parameter.get("required") is not True:
        return "", (
            "Optional: not drafted. When a test needs it, add a value under parameter_values." + operation
            + ".<identity> (or .common for a value every identity sends)."
        )
    return "requesters", (
        "Sent by the requesting identity, including anonymous. Replace each placeholder with the value that "
        "identity sends; if every identity sends the same value, one parameter_values." + operation
        + ".common entry can replace them. Authentication belongs under identities.*.headers."
    )


def _parameter_notes(endpoint: Dict[str, Any], auth: AuthNames = NO_SPEC_AUTH,
                     swagger2: bool = False) -> List[Dict[str, Any]]:
    notes = []
    present_paths = set()
    operation = str(endpoint.get("method")) + " " + str(endpoint.get("path"))
    for parameter in endpoint["parameters"]:
        name, location = parameter.get("name"), parameter.get("in")
        if not isinstance(name, str) or not name:
            continue
        if location == "path":
            present_paths.add(name)
        schema = parameter.get("schema", parameter)
        schema = schema if isinstance(schema, dict) else {}
        item = {
            "name": name,
            "in": location,
            "required": location == "path" or parameter.get("required") is True,
            "type": schema.get("type", "unspecified"),
            "included_in_config": location == "path" or (
                location == "query" and parameter.get("required") is True
            ),
        }
        for keyword in ("style", "explode", "collectionFormat", "allowReserved"):
            if keyword in parameter:
                item[keyword] = parameter[keyword]
        if isinstance(schema.get("format"), str):
            item["format"] = schema["format"]
        if isinstance(schema.get("items"), dict):
            item["items_type"] = schema["items"].get("type", "unspecified")
        if "content" in parameter:
            item["content_parameter"] = True
        # Where build_config_scaffold drafts the value; removed before output.
        item["_draft"] = "resources" if item["included_in_config"] else ""
        if location in {"header", "cookie"} and endpoint.get("method") == "GET":
            item["_draft"], item["needs_review"] = _request_value_review(
                parameter, name, location, schema, operation, auth, swagger2,
            )
            item["included_in_config"] = bool(item["_draft"])
        elif location == "query" and _is_query_credential(name, auth):
            item["included_in_config"], item["_draft"] = False, ""
            item["needs_review"] = (
                "Carries authentication in the query string (an apiKey scheme or access_token). Query-string "
                "credentials are not supported: each URL is built from the resource owner's values and sent by "
                "every identity, so checks of this operation are INCONCLUSIVE before any request."
            )
        elif location not in {"path", "query", "body"}:
            item["needs_review"] = (
                "Header and cookie parameters are sent only for GET operations, and form parameters are "
                "not supported by the scanner. Identity authentication headers must be configured under "
                "identities.*.headers; do not assume an unsupported required parameter will be sent."
            )
        notes.append(item)
    # An undeclared template variable must not fall through to generated data.
    for name in re.findall(r"\{([^{}]+)\}", endpoint["path"]):
        if name not in present_paths:
            notes.append({
                "name": name, "in": "path", "required": True, "type": "unspecified",
                "included_in_config": True, "_draft": "resources",
                "needs_review": "Missing OpenAPI parameter declaration; fix the contract before scanning.",
            })
    return notes


def _security_notes(raw_spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    components = raw_spec.get("components", {})
    schemes = components.get("securitySchemes", {}) if isinstance(components, dict) else {}
    if not schemes:
        schemes = raw_spec.get("securityDefinitions", {})
    if not isinstance(schemes, dict):
        return []
    notes = []
    for name, scheme in schemes.items():
        if not isinstance(scheme, dict):
            continue
        item = {"name": str(name)}
        for keyword in ("type", "scheme", "in", "name"):
            if keyword in scheme:
                item["parameter_name" if keyword == "name" else keyword] = scheme[keyword]
        if "$ref" in scheme:
            item["needs_review"] = "Resolve this security scheme locally and configure authentication manually."
        notes.append(item)
    return notes


def _read_authorization_review(endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The GET/HEAD operations the read policy refuses by default, with the reason (RC-1, granttrace init).

    ``pending`` lists each UNKNOWN operation and each one refused only by its specification metadata:
    an operator may authorize them in read_authorizations after confirming they only read.
    ``not_releasable`` lists the operations a hard write signal refuses; no authorization releases
    them. Operation keys and fixed reason codes only; no metadata text is copied.
    """
    pending: List[Dict[str, Any]] = []
    hard: List[Dict[str, Any]] = []
    reads = 0
    for endpoint in endpoints:
        if endpoint.get("method") not in ("GET", "HEAD") or endpoint.get("unresolved_schema_error"):
            continue
        reads += 1
        decision = read_decision(endpoint)
        if decision["allowed"]:
            continue
        operation = endpoint["method"] + " " + endpoint["path"]
        signal = (decision.get("risk") or {}).get("safety_signal", "unspecified")
        item = {"operation": operation, "risk_class": decision["risk_class"],
                "reason": decision["evidence"] if decision["risk_class"] == "UNKNOWN" else "safety_signal=" + signal}
        (pending if decision["operator_clearable"] else hard).append(item)
    review: Dict[str, Any] = {
        "status": "needs_user_input" if pending else "none",
        "instruction": ("These operations are refused by default. Add an operation key to read_authorizations only "
                        "after confirming that it has no side effects; each authorization is listed in the plan "
                        "and the report. Specification metadata is not proof of a read."),
        "pending": pending,
        "not_releasable": hard,
    }
    if reads and len(pending) + len(hard) == reads and any(item["risk_class"] == "UNKNOWN" for item in pending):
        # Every documented read is refused: typical of operationIds generated from the HTTP method.
        review["no_read_evidence"] = (
            "No documented GET or HEAD operation has read evidence, so a scan with this configuration tests none "
            "of them. Operations without an operationId, or with one that does not start with a read verb (such "
            "as user_details or ordersIndex), have none. "
            "Authorize the reviewed operations in "
            "read_authorizations, or, against a test environment, pass --authorize-unverified-reads to release "
            "every UNKNOWN GET/HEAD; neither releases an operation in not_releasable.")
    return review


def build_config_scaffold(spec_path: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Return a blocked config and a separate human review checklist.

    Reuse the scanner's local JSON/YAML parser and its safe reference handling.
    Never copy example/default resource IDs, credentials, or inferred policies.
    """
    parser = OpenAPIParser(spec_path)
    endpoints = parser.get_endpoints()
    auth = _spec_auth_names(parser)
    swagger2 = str(parser.raw_spec.get("swagger", "")).startswith("2.")
    draft: Dict[str, Any] = {
        "description": "INCOMPLETE offline draft. Complete the companion checklist before scanning.",
        DRAFT_KEY: {"status": "needs_user_input", "version": 1},
        "identities": {
            name: {"id": _input(name + " test account id"), "token": None,
                   "headers": {}, "parameters": {}}
            for name in ("owner", "visitor")
        },
        "parameter_values": {},
        "write_allowlist": [],
        "read_authorizations": [],
        "readbacks": {},
        "bola": {},
    }
    draft["identities"]["anonymous"] = {
        "id": None, "token": None, "headers": {}, "parameters": {},
    }
    checklist: Dict[str, Any] = {
        "status": "needs_user_input",
        "offline": True,
        "limitations": [
            "OpenAPI cannot establish resource ownership or which identities should be allowed access.",
            "OpenAPI cannot prove an independent GET observes committed PATCH or PUT changes or strong "
            "consistency.",
            "This draft is incomplete and blocked; generating it sends no requests and authorizes no writes.",
            "Schema defaults and examples are not trusted as test resources or credentials and are not copied.",
        ],
        "steps": [
            "Use a dedicated authorized test target and disposable resources.",
            "Fill owner and visitor with distinct real test-account IDs and authentication. For Bearer auth, "
            "set identities.*.token to 'Bearer <test credential>'; for a session cookie, fill the drafted "
            "identities.*.parameters value (each identity's own session, sent with every request); for custom "
            "authentication, use identities.*.headers and auth_header_names. Every identity, roles included, "
            "must send each credential that every security requirement includes. Ordinary cookies (theme, "
            "language) are no authentication. Keep anonymous credentials empty. To keep credentials out of "
            "this file, write ${NAME} in any value under identities (for example 'Bearer ${OWNER_TOKEN}'); "
            "GrantTrace reads the environment variable when it loads the configuration.",
            "Replace every resource placeholder with an existing resource belonging to the named test "
            "identity. Parameter values are JSON values of the declared type, not Python list/boolean text. "
            "Fill optional query parameters deliberately when needed; do not guess resource ownership.",
            "Fill the drafted GET header and cookie values for owner, visitor and anonymous: each requesting "
            "identity sends its own. Keep authentication under identities.*.headers, and check each "
            "operation's parameter notes for headers and cookies that were not drafted.",
            "Confirm permitted and denied access, including same-team sharing and administrator access, "
            "before treating cross-identity access as a finding. Configure bola.expected_public only for "
            "confirmed public operations and resource_id_paths only for confirmed response identifiers.",
            "For each PATCH or PUT you intend to test, independently verify the GET readback path, field_map "
            "(written field -> response field), resource parameters, consistency, baseline and rollback. "
            "Remove unused readback entries; never infer strong consistency from a similar path.",
            "Keep write_allowlist empty. Scans of your API are read-only: PATCH and PUT checks stop before "
            "any write to an external target, because GrantTrace cannot verify the target's authoritative state.",
            "Review read_authorization_review: a GET/HEAD operation without consistent read evidence (UNKNOWN), "
            "or refused only because of its specification metadata, is not scanned. After confirming that it "
            "only reads, list its operation key in read_authorizations; a path, query, body or method write "
            "signal is never released.",
            "After completing this review, replace all __GRANTTRACE_INPUT__: placeholders and remove "
            "_granttrace_draft. Run 'granttrace validate --spec <spec> --config <config>', then 'granttrace plan' "
            "with the same files and review the plan before any scan. Validation does not prove business policy.",
        ],
        "security_schemes": _security_notes(parser.raw_spec),
        "identities": [
            {"identity": name, "status": "needs_user_input",
             "missing": ["test-account id", "distinct test authentication"],
             "config_paths": ["identities." + name + ".id", "identities." + name + ".token",
                              "identities." + name + ".headers"],
             "instruction": "Use token or explicit authentication headers appropriate to the API; "
                            "the account must have the role you intend to test."}
            for name in ("owner", "visitor")
        ],
        "operations": [],
    }
    # A session cookie a security requirement uses is each identity's credential, sent with every request.
    sessions = _session_cookies(parser, endpoints)
    for scheme_note in checklist["security_schemes"]:
        cookie = sessions.get(scheme_note["name"])
        if cookie is None:
            continue
        scheme_note["config_paths"] = []
        for identity in RESOURCE_IDENTITIES:
            existing = draft["identities"][identity]["parameters"]
            key = next((key for key in existing if key.lower() == cookie.lower()), cookie)
            existing.setdefault(key, _input(identity + " session cookie " + cookie))
            scheme_note["config_paths"].append("identities." + identity + ".parameters." + key)
        for identity_note in checklist["identities"]:
            identity_note["config_paths"].append("identities." + identity_note["identity"] + ".parameters." + cookie)
        earlier = scheme_note.get("needs_review")  # A $ref scheme keeps its own note.
        scheme_note["needs_review"] = (earlier + " " if earlier else "") + (
            "Session cookie: drafted for owner and visitor under identities.*.parameters." + cookie + " and sent "
            "with every request of that identity. Give each its own session, distinct from the other; give "
            "every role in identities.roles its own under identities.roles.<role>.parameters." + cookie + ". "
            "Anonymous requests never send it. Remove the drafted values only if the identities authenticate "
            "in another way the specification allows."
        )
    get_paths = sorted({endpoint["path"] for endpoint in endpoints if endpoint["method"] == "GET"})
    checklist["available_get_paths"] = get_paths
    checklist["read_authorization_review"] = _read_authorization_review(endpoints)
    for endpoint in endpoints:
        operation = endpoint["method"] + " " + endpoint["path"]
        supported = endpoint["method"] in {"GET", *WRITE_METHODS}
        parameters = _parameter_notes(endpoint, auth, swagger2)
        entry: Dict[str, Any] = {
            "operation": operation,
            "scan_supported": supported,
            "parameters": parameters,
            "needs_user_input": [
                "Confirm the intended allowed/denied identities and resource ownership; "
                "same-team sharing or administrator access can be legitimate."
            ] if supported else ["This operation method is not actively tested by GrantTrace."],
        }
        values: Dict[str, Dict[str, str]] = {}
        for parameter in parameters:
            target = parameter.pop("_draft", "")
            if not supported:
                parameter["included_in_config"] = False
            if not supported or not target:
                continue
            name = parameter["name"]
            parameter["status"] = "needs_user_input"
            if target in {"identity_headers", "identity_parameters"}:
                # Identity headers and parameters apply to every operation.
                section, label = (("headers", "authentication header") if target == "identity_headers"
                                  else ("parameters", "authentication cookie"))
                parameter["config_paths"] = []
                for identity in RESOURCE_IDENTITIES:
                    existing = draft["identities"][identity][section]
                    # Another operation may already declare it, in different letter case.
                    key = next((key for key in existing if key.lower() == name.lower()), name)
                    existing.setdefault(key, _input(identity + " " + label + " " + name))
                    parameter["config_paths"].append("identities." + identity + "." + section + "." + key)
                continue
            identities = REQUESTERS if target == "requesters" else RESOURCE_IDENTITIES
            label = "request " + parameter["in"] if target == "requesters" else "resource parameter"
            parameter["config_paths"] = [
                "parameter_values." + operation + "." + identity + "." + name for identity in identities
            ]
            for identity in identities:
                values.setdefault(identity, {})[name] = _input(identity + " " + label + " " + name)
        if values:
            draft["parameter_values"][operation] = {
                identity: values[identity] for identity in REQUESTERS if identity in values
            }
        if endpoint["method"] in WRITE_METHODS:
            draft["readbacks"][operation] = {
                "method": "GET", "path": _input("verified GET readback path"),
                "consistency": _input("verified strong, weak, or eventual consistency"),
                "field_map": {},
            }
            schema = endpoint.get("request_schema")
            properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
            entry["readback_review"] = {
                "candidate_get_paths": [path for path in get_paths if path == endpoint["path"]],
                "candidate_written_fields": sorted(properties) if isinstance(properties, dict) else [],
                "missing": ["verified GET path", "write-to-response field_map", "consistency guarantee",
                            "readback resource parameters", "baseline and successful rollback"],
                "instruction": "Candidates describe contract shapes only; verify each against real test behavior. "
                               "Nested fields use dot/bracket paths, for example data.role or members[0].role.",
            }
            if endpoint["method"] == "PUT":
                entry["readback_review"]["missing"].append("complete root document readback")
                entry["readback_review"]["instruction"] += (
                    " PUT replaces the whole resource: the readback must return the complete root document "
                    "(no snapshot_path envelope), field_map must map each written field to the same path, "
                    "ignore_readback_paths and baseline_payload must stay empty, and only application/json "
                    "bodies are supported."
                )
        checklist["operations"].append(entry)
    return draft, checklist


def write_config_scaffold(spec_path: str, output_path: str) -> Tuple[Path, Path]:
    """Write both new files exclusively, refusing to overwrite either one."""
    output = Path(output_path).expanduser()
    if output.suffix.lower() != ".json":
        raise ValueError("the configuration draft must be a .json file")
    checklist_path = output.with_suffix(".checklist.json")
    for destination in (output, checklist_path):
        if destination.exists() or destination.is_symlink():
            raise ValueError(f"Refusing to overwrite existing file: {destination}")
    draft, checklist = build_config_scaffold(spec_path)
    contents = [json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
                for value in (draft, checklist)]
    output.parent.mkdir(parents=True, exist_ok=True)
    created: List[Path] = []
    try:
        for destination, content in zip((output, checklist_path), contents):
            with destination.open("x", encoding="utf-8") as handle:
                created.append(destination)
                handle.write(content)
    except Exception:
        # Only remove files created by this call; preserve any pre-existing peer.
        for destination in reversed(created):
            destination.unlink()
        raise
    return output, checklist_path
