"""Safe POSIX cURL templates for the runtime's confirmed finding collection.

Identity values are consumed here and never become report metadata. This output
boundary always redacts, independently of the sensitive-evidence opt-in.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Iterable, Mapping, Optional
from urllib.parse import quote, unquote, urlsplit

from granttrace.bopla import confirmation_supported
from granttrace.scan_safety import read_only_risk, read_path_risk
from granttrace.evidence import MAX_TEXT_CHARS, REDACTED, redact_payload, sanitize_evidence, sanitize_text, sanitize_url
from granttrace.models import parse_operation_key


_HEADER_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_HOST = re.compile(
    r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?\Z"
)
_CONTENT_TYPE = re.compile(
    r'application/(?:json|merge-patch\+json)'
    r'(?: *; *[!#$%&\'*+\-.^_`|~0-9A-Za-z]+ *= *'
    r'(?:[!#$%&\'*+\-.^_`|~0-9A-Za-z]+|"(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\[\x20-\x7e])*"))*\Z',
    re.IGNORECASE,
)
_LIMIT_MARKERS = ("[TRUNCATED]", "[DEPTH_LIMIT]", "[NODE_LIMIT]", "[ITEM_LIMIT]", "_truncated_entries")
SUPPORTED_REPORT_LANGS = ("en", "zh-CN")
_VISITOR_NOTE = {
    "en": "POSIX shell; authentication values are Visitor placeholders — supply authorized test credentials.",
    "zh-CN": "POSIX shell；认证值为 Visitor 占位符，请填入授权测试凭据。",
}
_ANONYMOUS_NOTE = {
    "en": "POSIX shell; anonymous reproduction includes no credentials.",
    "zh-CN": "POSIX shell；匿名复现不包含身份凭据。",
}
_REDACTED_SUFFIX = {
    "en": " Some values were redacted; supply test values manually.",
    "zh-CN": " 部分值已脱敏，请补全测试值。",
}


@dataclass(frozen=True)
class CurlTemplate:
    command: str
    redacted: bool
    note: str


def _encoded_text_is_safe(value: str, secrets: tuple[str, ...]) -> bool:
    if re.search(r"%25", value, re.IGNORECASE):
        return False
    if not re.search(r"%[0-9A-Fa-f]{2}", value):
        return True
    # Inspect the entire text as one URI segment using the existing URL-aware
    # boundary. Literal slashes must not split a partially encoded credential.
    uri = quote(value, safe="%")
    safe = sanitize_evidence({"request_url": uri}, secret_values=secrets)
    return isinstance(safe, dict) and safe.get("request_url") == uri


def _safe_headers(
    identity_headers: Mapping[str, str], secrets: tuple[str, ...], prefix: str = "VISITOR",
) -> Optional[list[tuple[str, str]]]:
    headers = []
    seen = set()
    for name, value in identity_headers.items():
        if (not isinstance(name, str) or not isinstance(value, str) or not value
                or not _HEADER_TOKEN.fullmatch(name) or "%" in name
                or any(not character.isprintable() for character in value)
                or sanitize_text(name, secret_values=secrets) != name):
            return None
        normalized = name.lower()
        if normalized in seen:
            return None
        seen.add(normalized)
        if normalized == "authorization":
            display_name = "Authorization"
            if re.match(r"(?i)^Bearer(?: |$)", value):
                placeholder = f"Bearer <{prefix}_TOKEN>"
            elif re.match(r"(?i)^Basic(?: |$)", value):
                placeholder = f"Basic <{prefix}_CREDENTIAL>"
            else:
                placeholder = f"<{prefix}_TOKEN>"
        else:
            acronyms = {"api": "API", "id": "ID"}
            display_name = "-".join(acronyms.get(part.lower(), part.capitalize()) for part in name.split("-"))
            label = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper() or "HEADER"
            placeholder = f"<{prefix}_{label}>"
        if (sanitize_text(display_name, secret_values=secrets) != display_name
                or sanitize_text(placeholder, secret_values=secrets) != placeholder):
            return None
        headers.append((display_name, placeholder))
    # A missing authentication shape must not become an anonymous curl.
    return headers or None


def _valid_url(value: str) -> bool:
    if (not value or len(value) > MAX_TEXT_CHARS
            or any(character.isspace() or character == "\\" or not character.isprintable()
                   for character in value)
            or re.search(r"%(?![0-9A-Fa-f]{2})|%25", value, re.IGNORECASE)):
        return False
    decoded = unquote(value)
    if any(character == "\\" or not character.isprintable() for character in decoded):
        return False
    try:
        parts = urlsplit(value)
        host = parts.hostname
        # Accessing .port also validates its syntax and range.
        parts.port
        if parts.scheme not in {"http", "https"} or not host or "%" in host:
            return False
        try:
            address = ip_address(host)
            authority_pattern = (r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?\Z"
                                 if address.version == 6 else r"[0-9.]+(?::[0-9]+)?\Z")
        except ValueError:
            if not _HOST.fullmatch(host) or re.fullmatch(r"[0-9.]+", host):
                return False
            authority_pattern = r"[A-Za-z0-9.-]+(?::[0-9]+)?\Z"
        if not re.fullmatch(authority_pattern, parts.netloc.rsplit("@", 1)[-1]):
            return False
        return True
    except (ValueError, UnicodeError):
        return False


def _safe_url(value: object, secrets: tuple[str, ...]) -> Optional[tuple[str, bool]]:
    if not isinstance(value, str) or not _valid_url(value):
        return None
    authority = urlsplit(value).netloc.rsplit("@", 1)[-1]
    if sanitize_text(authority, secret_values=secrets) != authority:
        return None
    # Preserve the existing omission boundary for an encoded private path.
    # Sanitizing it first would erase the reason the original cannot be used
    # as a reproduction target, especially across literal '/' segments.
    if not _encoded_text_is_safe(urlsplit(value).path, secrets):
        return None
    # The URL-aware boundary decodes path segments before known-secret matching.
    # Nested percent encoding is rejected above rather than risking another
    # encoded echo beyond the existing sanitizer's supported decoding depth.
    evidence = sanitize_evidence({"request_url": sanitize_url(value)}, secret_values=secrets)
    safe = evidence.get("request_url") if isinstance(evidence, dict) else None
    if not isinstance(safe, str):
        return None
    safe = sanitize_text(safe, secret_values=secrets)
    if (not _valid_url(safe) or any(marker in safe for marker in _LIMIT_MARKERS)
            or not _encoded_text_is_safe(urlsplit(safe).path, secrets)):
        return None
    return safe, safe != value or REDACTED in unquote(safe)


def _safe_payload(value: object, secrets: tuple[str, ...]) -> Optional[tuple[str, bool]]:
    if not isinstance(value, dict) or not value:
        return None
    # Runtime injected_payload keys are field paths, not a serialized PATCH
    # document. Only unambiguous object-root fields can express this template.
    if any(not isinstance(key, str) or not key or any(character in key for character in ".[]")
           or any(not character.isprintable() for character in key) for key in value):
        return None
    if any(item is not None and not isinstance(item, (str, bool, int, float)) for item in value.values()):
        return None
    try:
        original = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        # Plain JSON strings are not necessarily URLs. When they contain URL
        # escapes, ask the existing URL-aware boundary to inspect decoded
        # segments too; omit ambiguous text rather than preserving an encoded
        # credential that the ordinary text boundary cannot recognize.
        texts = [*value, *(item for item in value.values() if isinstance(item, str))]
        if any(not _encoded_text_is_safe(text, secrets) for text in texts):
            return None
        safe = redact_payload(value, include_sensitive=False, secret_values=secrets)
        # A redacted field name cannot still describe the tested mutation.
        if not isinstance(safe, dict) or set(safe) != set(value):
            return None
        rendered = json.dumps(safe, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
        if any(marker in rendered for marker in _LIMIT_MARKERS):
            return None
        return rendered, rendered != original or REDACTED in rendered
    except (TypeError, ValueError, OverflowError, RecursionError):
        return None


def _role_note(role_name: str, lang: str) -> str:
    if lang == "zh-CN":
        return f"POSIX shell；认证值为角色 {role_name} 占位符，请填入授权测试凭据。"
    return f"POSIX shell; authentication values are placeholders for role '{role_name}' — supply authorized test credentials."


def build_reproduction_templates(
    findings: Iterable[Mapping[str, object]],
    visitor_headers: Mapping[str, str],
    secret_values: Iterable[str] = (),
    *,
    role_headers: Optional[Mapping[str, Mapping[str, str]]] = None,
    lang: str = "en",
) -> dict[int, CurlTemplate]:
    """Build templates indexed by finding position, omitting unsafe metadata.

    The runtime finding collection contains confirmed records without a verdict
    field. An explicit verdict is accepted only when it is exactly CONFIRMED.
    The supplied headers must be the auditor's effective Visitor headers (and
    optional per-role headers for RBAC findings), after token overrides; every
    value is replaced here with a safe placeholder.
    """
    if lang not in SUPPORTED_REPORT_LANGS:
        raise ValueError(f"Unsupported report language: {lang!r}")
    supplied_secrets = (secret_values,) if isinstance(secret_values, str) else tuple(secret_values)
    extra_role_values: list[str] = []
    if isinstance(role_headers, Mapping):
        for role_map in role_headers.values():
            if isinstance(role_map, Mapping):
                extra_role_values.extend(v for v in role_map.values() if isinstance(v, str) and v)
    secrets = tuple(value for value in (*supplied_secrets, *visitor_headers.values(), *extra_role_values)
                    if isinstance(value, str) and value)
    default_visitor_headers = _safe_headers(visitor_headers, secrets, prefix="VISITOR")
    templates = {}
    for index, finding in enumerate(findings):
        if "verdict" in finding and finding["verdict"] != "CONFIRMED":
            continue
        cwe = finding.get("cwe")
        check = finding.get("check")
        valid, method, path, _, _ = parse_operation_key(finding.get("endpoint"))
        if not valid or any(character == "\\" or not character.isprintable() for character in path):
            continue
        evidence = finding.get("evidence")
        evidence = evidence if isinstance(evidence, Mapping) else {}
        if evidence.get("property_privacy_pending"):
            # A selected Owner baseline may never arrive. A concrete URL can
            # reflect an as-yet unknown private value from another operation.
            # Keep the finding, but do not publish an automatic request template.
            continue
        decision = evidence.get("decision_evidence")
        decision = decision if isinstance(decision, Mapping) else {}
        is_bopla = cwe == "CWE-200" and check == "BOPLA"
        is_bopla_exposure = (
            cwe == "CWE-200"
            and (check == "BOPLA_EXPOSURE" or finding.get("type") == "BOPLA (Excessive Sensitive Data Exposure)")
            and bool(evidence.get("exposed_sensitive_paths"))
            and not evidence.get("missing_evidence")
        )
        is_rbac = check == "RBAC" or str(finding.get("type", "")).startswith("BFLA (RBAC")
        if is_bopla and (not confirmation_supported(decision) or evidence.get("duplicate_of")):
            continue
        if cwe in {"CWE-639", "CWE-306", "CWE-285"} or is_bopla or is_bopla_exposure:
            if method != "GET":
                continue
        elif cwe == "CWE-915":
            # Findings record the injected field probe, not the complete PUT
            # replacement and restore documents. A partial PUT template would
            # delete omitted fields on a conforming server; omit it.
            if method != "PATCH":
                continue
        else:
            continue
        evidence_target = evidence.get("target_url")
        finding_target = finding.get("target_url")
        if evidence_target and finding_target and evidence_target != finding_target:
            continue
        target = evidence_target or finding_target
        url = _safe_url(target, secrets)
        if url is None:
            continue
        safe_url, redacted = url
        if (is_bopla or is_bopla_exposure) and (
            read_path_risk(safe_url) or read_only_risk({"method": method, "path": urlsplit(safe_url).path})
        ):
            continue
        anonymous = cwe == "CWE-306" or (is_bopla and decision.get("subject_identity") == "anonymous")
        selected_headers = default_visitor_headers
        base_note = _ANONYMOUS_NOTE[lang] if anonymous else _VISITOR_NOTE[lang]
        if is_rbac:
            role_name = evidence.get("rbac_role")
            if (not isinstance(role_headers, Mapping) or not isinstance(role_name, str)
                    or not re.fullmatch(r"[A-Za-z0-9_.-]+", role_name)
                    or role_name not in role_headers
                    or not isinstance(role_headers[role_name], Mapping)
                    or sanitize_text(role_name, secret_values=secrets) != role_name):
                # Never substitute Visitor headers for an RBAC role violation.
                continue
            role_prefix = re.sub(r"[^A-Za-z0-9]+", "_", f"ROLE_{role_name}").strip("_").upper() or "ROLE"
            selected_headers = _safe_headers(role_headers[role_name], secrets, prefix=role_prefix)
            base_note = _role_note(role_name, lang)
        lines = ["curl --globoff -X " + shlex.quote(method) + " " + shlex.quote(safe_url)]
        if not anonymous:
            if selected_headers is None:
                continue
            lines.extend("-H " + shlex.quote(name + ": " + placeholder) for name, placeholder in selected_headers
                         if method != "PATCH" or name.lower() != "content-type")
        if method == "PATCH":
            content_type = evidence.get("request_content_type")
            if (not isinstance(content_type, str) or not _CONTENT_TYPE.fullmatch(content_type)
                    or sanitize_text(content_type, secret_values=secrets) != content_type
                    or not _encoded_text_is_safe(content_type, secrets)):
                continue
            payload = _safe_payload(finding.get("injected_payload"), secrets)
            if payload is None:
                continue
            rendered, payload_redacted = payload
            redacted = redacted or payload_redacted
            lines.extend(("-H " + shlex.quote("Content-Type: " + content_type),
                          "--data " + shlex.quote(rendered)))
        note = base_note + (_REDACTED_SUFFIX[lang] if redacted else "")
        command = " ".join(lines)
        templates[index] = CurlTemplate(command, redacted, note)
    return templates
