"""Bounded evidence sanitization for bodies, URLs, errors, and result metadata.

Detection operates on original responses. Use these helpers at evidence/report
boundaries. ``include_sensitive=True`` is an explicit disclosure opt-in.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import math
import re
import threading
from decimal import Decimal, InvalidOperation
from http.cookies import CookieError, SimpleCookie
from functools import lru_cache
from typing import Any, Callable, Iterable
from urllib.parse import quote, unquote, unquote_plus, urlencode, urlsplit, urlunsplit

from granttrace.models import parse_operation_key

MAX_TEXT_CHARS = 4096
MAX_DEPTH = 12
MAX_CONTAINER_ITEMS = 100
MAX_NODES = 1000
MAX_TOTAL_TEXT_CHARS = 65536
REDACTED = "[REDACTED]"
PROPERTY_EVIDENCE_LOCK = threading.RLock()
# Forms derived from a credential (its base64 encodings, the user:password pair and the password
# inside an HTTP Basic credential) are matched only from this length on: shorter strings occur in
# ordinary text. The credential as configured is matched whatever its length.
MIN_DERIVED_SECRET_LENGTH = 8
# The value of one cookie in a Cookie header is matched from the same length on, and from this one when the
# name of the cookie identifies a credential: a browser also sends settings ("lang=en; cookie_consent=1").
MIN_NAMED_COOKIE_LENGTH = 4

SENSITIVE_KEYS = {
    "authorization", "password", "passwd", "secret", "cookie", "token", "api_key",
    "apikey", "private_key", "salary", "ssn", "phone", "email", "address",
    "name", "full_name", "first_name", "last_name", "phone_number", "mobile",
    "telephone", "id_number", "identity_number", "national_id", "credit_card",
}
# A report title is diagnostic metadata, but a response title/content may carry
# arbitrary private business data. Keep that distinction at the output boundary.
BUSINESS_CONTENT_KEYS = {"title", "department", "content"}
BODY_KEYS = {"body", "response_body", "request_body", "raw_body"}
PAYLOAD_KEYS = {"payload", "request_payload", "response_payload"}
URL_KEYS = {"url", "uri", "target", "endpoint_url", "request_url", "response_url", "error_url"}
FIELD_PATH_KEYS = {"private_data_paths", "owner_private_data_paths", "matched_private_data_paths"}
_FIELD_PATH = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_]*|\[\d+\])(?:\.[A-Za-z_][A-Za-z0-9_]*|\[\d+\])*")

# The patterns below run on text that the target chooses, of any length up to --max-response-bytes:
# - A word starts after anything but an ASCII letter, digit or "_". To \b and \w a Chinese character is
#   a word character as well, and Chinese is written without a space before "Bearer" or an address.
# - Each finds its start once per run of characters. A pattern that is tried again at every character
#   of a run, and reads the rest of the run each time, takes quadratic time.
# A URL ends at white space, a quote or an angle bracket; only a run with a "/" can hold one.
_URL_RUN = re.compile(r"(?<![^\s<>\"'])[^\s<>\"'/]*/[^\s<>\"']*")
_ABSOLUTE_URL = re.compile(r"(?i)(?<![A-Za-z0-9_])(?:https?|wss?)://(?=.)")
_URL_PATH = re.compile(r"(?<![A-Za-z0-9_])/")
_SENSITIVE_ASSIGNMENT = re.compile(
    r"""(?ix)(?<![A-Za-z0-9_])['"]?
    (password|passwd|secret|access[_ -]?token|refresh[_ -]?token|token|
     api[_ -]?key|private[_ -]?key|authorization|cookie|full[_ -]?name|
     first[_ -]?name|last[_ -]?name|phone(?:[_ -]?number)?|mobile|salary|
     ssn|email|address|national[_ -]?id|id[_ -]?number)
    ['"]?\s*[:=\uff1a\uff1d]\s*  # also the full-width forms
    (?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^;\r\n&}\]]+)
    """
)
_COOKIE_PAIR = r'''[!#$%&'*+\-.^_`|~0-9A-Za-z]+\s*=\s*(?:"(?:\\.|[^"\\])*"|[^\x00-\x20\x7f";,]*)'''
_COOKIE_PAIR_PATTERN = re.compile(_COOKIE_PAIR)
_COOKIE_HEADER = re.compile(r"\s*" + _COOKIE_PAIR + r"(?:\s*;\s*" + _COOKIE_PAIR + r")*\s*;?\s*")
_NUMERIC_SECRET = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")
# Inline scrubbing runs on every evidence string; keep its patterns compiled.
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----.*?(?:-----END (?:[A-Z ]+ )?PRIVATE KEY-----|$)", re.DOTALL,
)
_AUTH_SCHEME_VALUE = re.compile(r"(?i)(?<![A-Za-z0-9_])(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
# A credential of an Authorization header: an auth-scheme token, then its value (RFC 9110 section 11.4).
_AUTH_SCHEME_CREDENTIAL = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+[ \t]+(\S.*)", re.DOTALL)
# Group 1 of these two is what stands before the value in its run of characters; it is kept. Addresses
# that follow each other without a break ("a@x.example-b@y.example") are one match.
_JWT = re.compile(
    r"(?a)(?<![A-Za-z0-9_-])((?:(?!\beyJ)[A-Za-z0-9_-])*)\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"
)
_EMAIL = re.compile(
    r"(?a)(?<![A-Za-z0-9._%+-])([.%+-]*)\b(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)+"
)
_CN_MOBILE = re.compile(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)")
_US_SSN = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")


@lru_cache(maxsize=4096)
def _normalized_key(key: str) -> str:
    key = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", key)
    key = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    return re.sub(r"[\s.-]+", "_", key.lower())


AUTH_CREDENTIAL_KEYS = frozenset({
    "authorization", "password", "passwd", "pwd", "secret", "cookie", "token",
    "api_key", "apikey", "private_key", "jwt", "sid", "auth", "bearer", "ticket",
})
_AUTH_CREDENTIAL_SUBSTRINGS = (
    "password", "passwd", "secret", "token", "apikey", "privatekey",
    "authorization", "cookie", "session", "credential", "jwt",
)


@lru_cache(maxsize=4096)
def is_auth_credential_key(key: str) -> bool:
    """Whether a field or parameter name identifies authentication material rather than business PII."""
    normalized = _normalized_key(key)
    compact = normalized.replace("_", "")
    return normalized in AUTH_CREDENTIAL_KEYS or any(token in compact for token in _AUTH_CREDENTIAL_SUBSTRINGS)


_RESOURCE_IDENTIFIER_KEYS = frozenset({"id", "uuid", "uid", "resource_id", "object_id"})
_RESOURCE_IDENTIFIER_SUFFIX = re.compile(r"(?:^|_)(?:id|uuid|uid)$")


@lru_cache(maxsize=4096)
def is_resource_identifier_key(key: str) -> bool:
    """Whether a parameter name identifies the object a request selects, such as ``session_id`` or ``ticketId``.

    The name rule of SmartDataGenerator.is_resource_identifier on the
    normalized name only: ``JSESSIONID`` or ``SID`` are no identifier names.
    """
    normalized = _normalized_key(key)
    return normalized in _RESOURCE_IDENTIFIER_KEYS or _RESOURCE_IDENTIFIER_SUFFIX.search(normalized) is not None


def is_credential_parameter(name: str, declared_names: Iterable[str] = ()) -> bool:
    """Whether a configured parameter or body field holds authentication material.

    A name that a security scheme or ``auth_header_names`` declares
    (``declared_names``, compared without case) always does. Otherwise a
    credential-like name does, unless it names a resource identifier: the
    value of ``session_id`` or ``token_id`` selects the object a request reads.
    Output redaction does not depend on this rule (see is_sensitive_key).
    """
    if str(name).strip().lower() in {str(item).strip().lower() for item in declared_names}:
        return True
    return is_auth_credential_key(name) and not is_resource_identifier_key(name)


@lru_cache(maxsize=4096)
def is_sensitive_key(key: str) -> bool:
    key = _normalized_key(key)
    compact = key.replace("_", "")
    return (
        key in SENSITIVE_KEYS
        or compact in {"fullname", "firstname", "lastname", "phonenumber"}
        or is_auth_credential_key(key)
    )


_is_sensitive_key = is_sensitive_key


def body_sha256(body: str) -> str:
    return hashlib.sha256((body or "").encode("utf-8", errors="replace")).hexdigest()


def _decoded_basic_credentials(value: str) -> tuple[str, ...]:
    """The user:password pair and the password inside an HTTP Basic credential (RFC 7617), if any."""
    match = re.fullmatch(r"(?i)\s*Basic\s+([A-Za-z0-9+/_-]+={0,2})\s*", value)
    if not match:
        return ()
    token = match.group(1).rstrip("=").replace("-", "+").replace("_", "/")
    try:
        decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return ()
    if ":" not in decoded:
        return ()
    return tuple(form for form in (decoded, decoded.partition(":")[2]) if len(form) >= MIN_DERIVED_SECRET_LENGTH)


def _base64_forms(value: str) -> tuple[str, ...]:
    """A credential echoed in standard or URL-safe base64, padded or not."""
    raw = value.encode("utf-8")
    standard = base64.b64encode(raw).decode("ascii")
    urlsafe = base64.urlsafe_b64encode(raw).decode("ascii")
    return standard, standard.rstrip("="), urlsafe, urlsafe.rstrip("=")


def _replace_urls(text: str, replace: Callable[[str], str]) -> str:
    """``text`` with every absolute URL, and every path that has a query, replaced."""
    def in_run(match: re.Match[str]) -> str:
        run = match.group()
        starts = [found.start() for found in (_ABSOLUTE_URL.search(run), _URL_PATH.search(run, 0, max(run.rfind("?"), 0)))
                  if found]
        return run[:min(starts)] + replace(run[min(starts):]) if starts else run

    return _URL_RUN.sub(in_run, text)


def _as_values(values: Iterable[str]) -> tuple[str, ...]:
    return (values,) if isinstance(values, str) else tuple(values)


def _credential_forms(credential_values: Iterable[str]) -> tuple[str, ...]:
    """The scanner's own credentials, each also without the Authorization scheme word it starts with.

    _secret_variants strips Bearer, Basic and Token from every configured value. A
    token can name another scheme (ApiKey, DPoP, ...) and a server can echo just its
    value. Only credentials are split this way, and only when that value has
    MIN_DERIVED_SECRET_LENGTH characters: a configured business value such as a name
    must not have its last words redacted everywhere.
    """
    values = tuple(str(value) for value in _as_values(credential_values) if value)
    without_scheme = []
    for value in values:
        match = _AUTH_SCHEME_CREDENTIAL.fullmatch(value.strip())
        if match and len(match.group(1).strip()) >= MIN_DERIVED_SECRET_LENGTH:
            without_scheme.append(match.group(1).strip())
    return values + tuple(without_scheme)


def is_cookie_credential(name: str, value: str) -> bool:
    """Whether the value of one cookie is redacted on its own, not only within the complete ``Cookie`` header.

    A setting such as "en" or "1", or the "=" that pads a base64 token, would be replaced all over the evidence.
    """
    if not value.strip("="):
        return False
    # "cookie" in the name of a cookie ("cookie_consent") says nothing about its value.
    named = is_auth_credential_key(re.sub(r"(?i)cookies?", "", name.strip()))
    return len(value) >= (MIN_NAMED_COOKIE_LENGTH if named else MIN_DERIVED_SECRET_LENGTH)


def _secret_variants(secret_values: Iterable[str]) -> tuple[str, ...]:
    # A generator must be consumed once, not once per leaf. Cover common encoded
    # echoes and tokens echoed without their Authorization scheme as well.
    values = {str(value) for value in _as_values(secret_values) if value}
    for value in tuple(values):
        match = re.fullmatch(r"(?i)(?:Bearer|Basic|Token)\s+(.+)", value)
        if match:
            values.add(match.group(1).strip())
        # Cookies are supplied as complete headers, but applications may echo
        # just one cookie's credential. Only split a complete cookie-shaped
        # string; retain the original secret even when parsing fails.
        if _COOKIE_HEADER.fullmatch(value):
            for pair in _COOKIE_PAIR_PATTERN.finditer(value):
                name, _, component = pair.group().partition("=")
                component = component.lstrip()
                if component.startswith('"'):
                    # SimpleCookie interprets request-cookie names such as
                    # path/domain/secure as Set-Cookie attributes. Use a
                    # neutral name only to decode the quoted value.
                    cookie = SimpleCookie()
                    try:
                        cookie.load("credential=" + component)
                    except CookieError:
                        continue
                    if "credential" not in cookie:
                        continue
                    component = cookie["credential"].value
                if is_cookie_credential(name, component):
                    values.add(component)
    # A server can also echo what a percent-encoded cookie decodes to, what an HTTP Basic credential encodes,
    # or a credential in base64.
    for value in tuple(values):
        decoded = unquote(value)
        if len(decoded) >= MIN_DERIVED_SECRET_LENGTH:
            values.add(decoded)
    for value in tuple(values):
        values.update(_decoded_basic_credentials(value))
    for value in tuple(values):
        if len(value) >= MIN_DERIVED_SECRET_LENGTH:
            values.update(_base64_forms(value))
    variants: set[str] = set()
    for value in values:
        # _replace_values also finds each of these percent-encoded.
        variants.update((value, json.dumps(value, ensure_ascii=True)[1:-1],
                         json.dumps(value, ensure_ascii=False)[1:-1]))
    return tuple(sorted(variants, key=len, reverse=True))


def _percent_decoded(text: str) -> set[str]:
    """``text`` and what it decodes to as a URL or a form, also where it is encoded up to three times."""
    readings = new = {text}
    for _ in range(3):
        new = {decode(reading) for reading in new for decode in (unquote, unquote_plus)} - readings
        readings = readings | new
    return readings


def _percent_encoded(value: str) -> re.Pattern[str]:
    """``value`` with each character as it is or percent-encoded, and a space also as "+"."""
    def encoded(char: str) -> str:  # "%2F", and "%252F" where it is encoded again
        return "(?i:" + "".join(f"%(?:25)*{byte:02X}" for byte in char.encode("utf-8", errors="surrogatepass")) + ")"

    def spellings(char: str) -> str:
        return f"(?:{encoded(char)}|{re.escape(char)}{'|[+]|' + encoded('+') if char == ' ' else ''})"

    return re.compile("".join(spellings(char) for char in value))


def _replace_values(text: str, values: Iterable[str]) -> str:
    """``text`` without ``values`` (longest first), also where it has them percent-encoded.

    Encoders differ in the characters that they leave as they are: encodeURIComponent keeps "!*'()", HTML forms
    and Java keep "*" but encode "~", Python keeps "/". So the values are looked for in the decoded text.
    """
    readings = _percent_decoded(text)
    plain = len(readings) == 1  # Nothing in it is percent-encoded.
    for value in values:
        if plain:
            text = text.replace(value, REDACTED)
        elif any(value in reading for reading in readings):
            text = _percent_encoded(value).sub(REDACTED, text)
    return text


class _Sanitizer:
    """Redacts evidence at an output boundary.

    ``secret_values`` are redacted by default. ``include_sensitive=True`` is the
    explicit disclosure opt-in: it keeps business evidence, sensitive-looking
    fields and those values, but never ``credential_values``, the scanner's own
    configured credentials, which are redacted in either mode.
    """

    def __init__(self, include_sensitive: bool, secret_values: Iterable[str], min_secret_length: int = 0,
                 credential_values: Iterable[str] = ()):
        self.include_sensitive = include_sensitive
        credentials = _credential_forms(credential_values)
        known = credentials if include_sensitive else _as_values(secret_values) + credentials
        self.secrets = tuple(secret for secret in _secret_variants(known) if len(secret) >= min_secret_length)
        self.numeric_secrets = set()
        for secret in self.secrets:
            if _NUMERIC_SECRET.fullmatch(secret):
                try:
                    self.numeric_secrets.add(Decimal(secret))
                except InvalidOperation:
                    # An opaque token may look numeric but have an exponent
                    # outside Decimal's supported range. Text redaction still
                    # applies to the complete credential.
                    pass
        self.nodes_remaining = MAX_NODES
        self.chars_remaining = MAX_TOTAL_TEXT_CHARS

    def _limit_text(self, text: str, limit: int = MAX_TEXT_CHARS) -> str:
        limit = max(0, min(limit, self.chars_remaining))
        result = text[:limit]
        self.chars_remaining -= len(result)
        return result + ("...[TRUNCATED]" if len(text) > limit else "")

    def _replace_known_secrets(self, text: str) -> str:
        return _replace_values(text, self.secrets)

    def digest(self, text: str) -> str:
        """SHA-256 of ``text`` after the values this boundary redacts are replaced.

        An unsalted digest of a body that echoes a credential lets a reader test
        guesses of that credential offline, so it is never taken over them. URLs
        are matched decoded, as in opt-in text. A JSON body whose escapes (such as
        \\u002f or \\/) still spell such a value is digested in its redacted,
        canonical JSON form instead.
        """
        scrubbed = self._credential_free_text(text)
        if self.secrets:
            try:
                canonical = json.dumps(json.loads(scrubbed), ensure_ascii=False, sort_keys=True)
            except (ValueError, RecursionError):
                canonical = None
            if canonical is not None:
                redacted = self._credential_free_text(canonical)
                if redacted != canonical:
                    return body_sha256(redacted)
        return body_sha256(scrubbed)

    def _scrub_inline(self, text: str) -> str:
        text = self._replace_known_secrets(text)
        text = _PRIVATE_KEY_BLOCK.sub("[PRIVATE KEY REDACTED]", text)
        text = _AUTH_SCHEME_VALUE.sub(r"\1 [REDACTED]", text)
        text = _SENSITIVE_ASSIGNMENT.sub(lambda m: m.group(1) + "=" + REDACTED, text)
        text = _JWT.sub(r"\1" + REDACTED, text)
        text = _EMAIL.sub(r"\1[EMAIL REDACTED]", text)
        text = _CN_MOBILE.sub("[PHONE REDACTED]", text)
        text = _US_SSN.sub("[SSN REDACTED]", text)
        return text

    def _credential_free_url(self, url: str) -> str:
        """Opt-in: the URL as it was, except query values and path text that carry a credential."""
        if not self.secrets or all(self._replace_known_secrets(form) == form
                                   for form in (url, unquote(url), unquote_plus(url))):
            return url
        try:
            parts = urlsplit(url)
        except ValueError:
            return self._replace_known_secrets(url)
        fields = []
        for field in parts.query.split("&") if parts.query else ():
            name, separator, value = field.partition("=")
            if separator and (self._replace_known_secrets(value) != value
                              or self._replace_known_secrets(unquote_plus(value)) != unquote_plus(value)):
                field = name + "=" + quote(REDACTED, safe="")
            fields.append(field)
        path = parts.path
        scrubbed_path = self._replace_known_secrets(unquote(path))
        if scrubbed_path != unquote(path):
            # A credential can contain '/' and so span path segments.
            path = "/".join(quote(segment, safe="[]_-.~{}") for segment in scrubbed_path.split("/"))
        return self._replace_known_secrets(urlunsplit((parts.scheme, parts.netloc, path, "&".join(fields),
                                                       parts.fragment)))

    def _credential_free_text(self, text: str) -> str:
        """Opt-in: the text as it was, without the configured credentials."""
        if not self.secrets:
            return text
        text = _replace_urls(text, self._credential_free_url)
        return self._replace_known_secrets(text)

    def url(self, url: str) -> str:
        if self.include_sensitive:
            return self._credential_free_url(url)
        try:
            parts = urlsplit(url)
            netloc = self._scrub_inline(parts.netloc.rsplit("@", 1)[-1])
            pairs = []
            fields = parts.query.split("&", MAX_CONTAINER_ITEMS) if parts.query else ()
            for index, field in enumerate(fields):
                if index >= MAX_CONTAINER_ITEMS:
                    pairs.append(("_truncated_params", REDACTED))
                    break
                name = unquote_plus(field.partition("=")[0])
                safe_name = self._scrub_inline(name) if "=" in field else "param"
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", safe_name):
                    safe_name = "param"
                pairs.append((safe_name, REDACTED))
            # Match the complete decoded path too: a credential can contain
            # '/' and be partially percent-encoded across multiple segments.
            # This changes display metadata only, never the wire request URL.
            decoded_path = unquote(parts.path)
            scrubbed_path = self._replace_known_secrets(decoded_path)
            if scrubbed_path != decoded_path:
                path = "/".join(quote(self._scrub_inline(segment), safe="[]_-.~{}")
                                for segment in scrubbed_path.split("/"))
            else:
                path_segments = []
                for segment in parts.path.split("/"):
                    decoded = unquote(segment)
                    scrubbed = self._scrub_inline(decoded)
                    path_segments.append(quote(scrubbed, safe="[]_-.~{}") if scrubbed != decoded else segment)
                path = "/".join(path_segments)
            # A configured credential can span path segments (for example a
            # token containing '/'). Segment decoding alone cannot match it.
            return self._replace_known_secrets(urlunsplit((parts.scheme, netloc, path, urlencode(pairs), "")))
        except (ValueError, UnicodeError):
            return "[URL OMITTED]"

    def text(self, text: str, depth: int = 0, business_payload: bool = False, field_path: bool = False) -> str:
        if not self.include_sensitive:
            stripped = text.lstrip()
            # A result field can itself hold an encoded JSON object. Redact it
            # structurally rather than allowing quoted sensitive keys through.
            looks_like_array = re.match(r'\[\s*(?:[\[{"\d-]|true\b|false\b|null\b|\])', stripped)
            if (stripped.startswith("{") or looks_like_array) and not (field_path and _FIELD_PATH.fullmatch(text)):
                try:
                    parsed = json.loads(text)
                except (ValueError, RecursionError):
                    return "[UNPARSEABLE JSON TEXT OMITTED; sha256=" + self.digest(text) + "]"
                if isinstance(parsed, (dict, list)):
                    safe = self.payload(parsed, depth + 1, business_payload)
                    return self._limit_text(json.dumps(safe, ensure_ascii=False, sort_keys=True))
            text = _replace_urls(text, self.url)
            text = self._scrub_inline(text)
        else:
            text = self._credential_free_text(text)
        return self._limit_text(text)

    def body(self, body: str, max_chars: int = MAX_TEXT_CHARS, depth: int = 0) -> str:
        text = body or ""
        # Preserve the original hash when already sanitized evidence crosses a
        # second output boundary.
        if re.fullmatch(r"\[UNPARSEABLE BODY OMITTED; sha256=[0-9a-f]{64}\]", text):
            return text
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError, RecursionError):
            if not self.include_sensitive:
                return "[UNPARSEABLE BODY OMITTED; sha256=" + self.digest(text) + "]"
            return self._limit_text(self._credential_free_text(text), max_chars)
        if isinstance(parsed, str) and not self.include_sensitive:
            return "[UNSTRUCTURED JSON STRING OMITTED; sha256=" + self.digest(text) + "]"
        rendered = json.dumps(self.payload(parsed, depth + 1, True), ensure_ascii=False, sort_keys=True)
        return self._limit_text(rendered, max_chars)

    def payload(self, value: Any, depth: int = 0, business_payload: bool = False, field_paths: bool = False,
                record_keys: _Sanitizer | None = None) -> Any:
        """``value`` without what this boundary redacts; ``record_keys`` is for sanitize_record."""
        if depth > MAX_DEPTH:
            return "[DEPTH_LIMIT]"
        if self.nodes_remaining <= 0:
            return "[NODE_LIMIT]"
        self.nodes_remaining -= 1
        if isinstance(value, dict):
            dict_result: dict[str, object] = {}
            for index, (key, item) in enumerate(value.items()):
                if index >= MAX_CONTAINER_ITEMS or self.nodes_remaining <= 0:
                    dict_result["_truncated_entries"] = len(value) - index
                    break
                normalized = _normalized_key(str(key))
                safe_key = (record_keys or self).text(str(key), depth)
                if not self.include_sensitive and (_is_sensitive_key(str(key)) or
                        (business_payload and normalized in BUSINESS_CONTENT_KEYS)):
                    self.nodes_remaining -= 1
                    dict_result[safe_key] = REDACTED
                elif normalized in BODY_KEYS | PAYLOAD_KEYS and isinstance(item, str):
                    self.nodes_remaining -= 1
                    dict_result[safe_key] = self.body(item, depth=depth + 1)
                elif normalized in URL_KEYS and isinstance(item, str):
                    self.nodes_remaining -= 1
                    dict_result[safe_key] = self._limit_text(self.url(item))
                else:
                    is_payload = business_payload or normalized in PAYLOAD_KEYS
                    dict_result[safe_key] = self.payload(item, depth + 1, is_payload,
                                                        normalized in FIELD_PATH_KEYS and not business_payload,
                                                        None if is_payload else record_keys)
            return dict_result
        if isinstance(value, (list, tuple)):
            list_result: list[object] = []
            for index, item in enumerate(value):
                if index >= MAX_CONTAINER_ITEMS or self.nodes_remaining <= 0:
                    list_result.append("[ITEM_LIMIT]")
                    break
                list_result.append(self.payload(item, depth + 1, business_payload, field_paths, record_keys))
            return list_result
        if isinstance(value, str):
            return self.text(value, depth, business_payload, field_paths)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            # JSON can turn an echoed numeric credential into a number, so
            # string-only substitution cannot protect this output boundary.
            if self.numeric_secrets and Decimal(str(value)) in self.numeric_secrets:
                return REDACTED
            return value
        if value is None or isinstance(value, bool):
            return value
        # repr() of bytes, exceptions, or user objects may contain credentials.
        return "[UNSUPPORTED VALUE OMITTED]"


def sanitize_url(url: str, include_sensitive: bool = False,
                 secret_values: Iterable[str] = (), credential_values: Iterable[str] = ()) -> str:
    sanitizer = _Sanitizer(include_sensitive, secret_values, credential_values=credential_values)
    return sanitizer._limit_text(sanitizer.url(url))


# Configured values shorter than this (a region code, a role name) are not redacted inside the text of
# an operation template or operationId, which they would corrupt ("/users" with "us"); they are redacted
# only where they make up a whole path segment, placeholder name or operationId.
MIN_EMBEDDED_SECRET_LENGTH = 8


def _short_secret_variants(secret_values: Iterable[str]) -> frozenset[str]:
    return frozenset(secret for secret in _secret_variants(secret_values) if len(secret) < MIN_EMBEDDED_SECRET_LENGTH)


def _is_one_of(text: str, values: frozenset[str]) -> bool:
    """Whether the whole ``text`` is one of ``values``, as it is or percent-encoded."""
    return not values.isdisjoint(_percent_decoded(text))


def sanitize_operation_key(value: Any, secret_values: Iterable[str] = ()) -> Any:
    """Sanitize an OpenAPI '<METHOD> /<path>' template without corrupting HTTP verbs or placeholders.

    See MIN_EMBEDDED_SECRET_LENGTH for configured values that are shorter.
    """
    if not isinstance(value, str) or not value:
        return value
    secrets = tuple(str(item) for item in secret_values if isinstance(item, str) and item)
    valid, method, path, _, _ = parse_operation_key(value.strip())
    if not valid:
        return sanitize_text(value, secret_values=secrets)
    short = _short_secret_variants(secrets)
    embedded = _Sanitizer(False, secrets, MIN_EMBEDDED_SECRET_LENGTH)
    placeholders: list[tuple[str, str]] = []
    combined = path + "\0" + "\0".join(secrets)
    salt = 0
    while f"__GT_TPL_{salt}_" in combined:
        salt += 1

    def mask_placeholder(match: re.Match[str]) -> str:
        raw_token = match.group(0)
        inner = raw_token[1:-1]
        safe_inner = REDACTED if _is_one_of(inner, short) else embedded.text(inner)
        raw_matched = any(secret == raw_token for secret in secrets)
        restored = (
            "{[REDACTED]}"
            if raw_matched and safe_inner == inner
            else "{" + quote(safe_inner, safe="[]_-.~") + "}"
            if safe_inner != inner
            else raw_token
        )
        marker = f"__GT_TPL_{salt}_{len(placeholders)}__"
        placeholders.append((marker, restored))
        return marker

    masked_path = re.sub(r"\{[^{}]+\}", mask_placeholder, path)
    sanitized_full = embedded._limit_text(embedded.url("http://granttrace.invalid" + masked_path))
    if sanitized_full == "[URL OMITTED]":
        safe_path = "/[REDACTED]"
    else:
        try:
            safe_path = urlsplit(sanitized_full).path or "/[REDACTED]"
        except ValueError:
            safe_path = "/[REDACTED]"
    if short:
        safe_path = "/".join(quote(REDACTED, safe="[]") if _is_one_of(segment, short) else segment
                             for segment in safe_path.split("/"))
    for marker, restored in placeholders:
        safe_path = safe_path.replace(marker, restored)
    if not safe_path.startswith("/"):
        safe_path = "/" + safe_path
    return f"{method} {safe_path}"


def sanitize_operation_id(value: Any, secret_values: Iterable[str] = ()) -> Any:
    """Sanitize a specification operationId without changing its JSON type.

    Text is sanitized as an operation template's path is (see
    MIN_EMBEDDED_SECRET_LENGTH); any other JSON value as evidence values are,
    so a number equal to a configured numeric credential is still redacted.
    """
    secrets = tuple(str(item) for item in secret_values if isinstance(item, str) and item)
    if not isinstance(value, str):
        return _Sanitizer(False, secrets).payload(value)
    if _is_one_of(value, _short_secret_variants(secrets)):
        return REDACTED
    return _Sanitizer(False, secrets, MIN_EMBEDDED_SECRET_LENGTH).text(value)


def sanitize_text(text: str, include_sensitive: bool = False, secret_values: Iterable[str] = (),
                  credential_values: Iterable[str] = ()) -> str:
    return _Sanitizer(include_sensitive, secret_values, credential_values=credential_values).text(text)


def redact_payload(value: Any, include_sensitive: bool = False, depth: int = 0,
                   secret_values: Iterable[str] = (), credential_values: Iterable[str] = ()) -> Any:
    return _Sanitizer(include_sensitive, secret_values, credential_values=credential_values).payload(value, depth, True)


def sanitize_body(body: str, include_sensitive: bool = False, max_chars: int = MAX_TEXT_CHARS,
                  secret_values: Iterable[str] = (), credential_values: Iterable[str] = ()) -> str:
    return _Sanitizer(include_sensitive, secret_values, credential_values=credential_values).body(body, max_chars)


def evidence_body_sha256(body: str, include_sensitive: bool = False, secret_values: Iterable[str] = (),
                         credential_values: Iterable[str] = ()) -> str:
    """The digest a report records for a response body: taken after the values the
    sanitizer would redact in this mode are replaced (issue #125). A body that
    echoes none of them keeps the plain SHA-256 of its text."""
    return _Sanitizer(include_sensitive, secret_values, credential_values=credential_values).digest(body or "")


def sanitize_evidence(value: Any, include_sensitive: bool = False,
                      secret_values: Iterable[str] = (), credential_values: Iterable[str] = ()) -> Any:
    return _Sanitizer(include_sensitive, secret_values, credential_values=credential_values).payload(value)


def sanitize_record(record: dict[str, Any], include_sensitive: bool = False,
                    secret_values: Iterable[str] = (), credential_values: Iterable[str] = ()) -> dict[str, Any]:
    """One record of a report or a plan as sanitize_evidence returns it, except that it keeps its own keys.

    They are the report's words and names from the configuration, not data. With test accounts called "owner" and
    "visitor", the evidence of both would be stored as "[REDACTED]", and one of the two would be lost. Values of at
    least MIN_EMBEDDED_SECRET_LENGTH characters are still replaced in them. The keys of a payload or a body are data.
    """
    sanitizer = _Sanitizer(include_sensitive, secret_values, credential_values=credential_values)
    keys = copy.copy(sanitizer)
    keys.secrets = tuple(secret for secret in sanitizer.secrets if len(secret) >= MIN_EMBEDDED_SECRET_LENGTH)
    safe: dict[str, Any] = sanitizer.payload(record, record_keys=keys)
    return safe


def redact_credentials(value: Any, credential_values: Iterable[str]) -> Any:
    """``value`` with the configured credentials replaced, and nothing else changed.

    The report writers apply this after the evidence boundary, in both modes, so
    that a record which kept a credential (in any form _secret_variants covers)
    cannot carry it into a report. Unlike the sanitizer it keeps the structure,
    applies no size limit and matches only credentials of at least
    MIN_DERIVED_SECRET_LENGTH characters, which the evidence boundary has already
    redacted in full; shorter ones could corrupt report labels.
    """
    variants = tuple(secret for secret in _secret_variants(_credential_forms(credential_values))
                     if len(secret) >= MIN_DERIVED_SECRET_LENGTH)
    if not variants:
        return value
    numeric = set()
    for secret in variants:
        if _NUMERIC_SECRET.fullmatch(secret):
            try:
                numeric.add(Decimal(secret))
            except InvalidOperation:
                pass

    def clean(node: Any) -> Any:
        if isinstance(node, str):
            return _replace_values(node, variants)
        if isinstance(node, dict):
            return {clean(key): clean(item) for key, item in node.items()}
        if isinstance(node, (list, tuple)):
            return type(node)(clean(item) for item in node)
        if isinstance(node, (int, float)) and not isinstance(node, bool) and numeric and math.isfinite(node) \
                and Decimal(str(node)) in numeric:
            return REDACTED
        return node

    return clean(value)


def sanitize_property_record(record: dict[str, Any], secret_values: Iterable[str] = (), *,
                             omit_responses: bool = False) -> dict[str, Any]:
    """Keep tool facts separate from business data in mandatory private evidence.

    Only the named record/evidence/decision schema has trusted keys. Arbitrary
    business dictionaries still use the ordinary strict sanitizer; a key named
    ``status`` in business data never receives a transport-metadata exemption.
    The shared lock also lets report snapshots coordinate with in-place history
    redaction without taking an auditor's result lock.
    """
    with PROPERTY_EVIDENCE_LOCK:
        sanitizer = _Sanitizer(False, secret_values)
        source_evidence = record.get("evidence")
        pending = bool(isinstance(source_evidence, dict) and source_evidence.get("property_privacy_pending"))
        identities = {"owner", "visitor", "visitor_cross", "visitor_self", "anonymous"}
        observations = identities | {"before", "after", "mutation", "rollback", "restored"}
        # Names of the observations a record was decided on (granttrace.results._batch_refusals): a closed set.
        observation_names = identities | {"privileged_role", "role"}
        observation_name_lists = {"refused_observations", "refused_shared_observations"}
        enums = {
            "check": {"BOLA", "BOPLA", "BFLA", "BROKEN_AUTH", "MASS_ASSIGNMENT", "ROLLBACK", "UNSUPPORTED",
                      "RBAC", "BOPLA_EXPOSURE"},
            "verdict": {"CONFIRMED", "SECURE", "PUBLIC", "AUTHORIZED", "SUSPICIOUS", "INCONCLUSIVE", "SKIPPED", "ERROR"},
            "subject_identity": {"visitor", "anonymous"},
            "field_access": {"allow", "deny"},
            "expected_visitor_access": {"allow", "deny"},
            "kind": {"VALID", "AUTH_DENIED", "APPLICATION_ERROR", "TRANSPORT_ERROR", "HTTP_CLIENT_ERROR",
                     "SERVER_ERROR", "HTTP_ERROR", "EMPTY_RESPONSE", "INVALID_RESPONSE"},
            # Which read-only policy layer refused a request of the check (granttrace.models.HTTPResult).
            "policy_layer": {"auditor", "transport_request", "transport_base", "transport_guard"},
        }
        counts = {"requests_attempted", "requests_sent", "transport_attempts", "http_requests_sent", "resource_group",
                  "safety_refusals",
                  "owner_meaningful_value_count", "visitor_meaningful_value_count", "shared_value_count",
                  "owner_specific_shared_value_count", "shared_resource_identifier_count",
                  "owner_only_shared_resource_identifier_count", "visitor_self_shared_resource_identifier_count"}
        reason_categories = {"conclusive", "error", "not_applicable", "detector_unimplemented", "safety_policy",
                             "invalid_input", "insufficient_evidence", "missing_baseline", "missing_resource_id"}
        # These labels originate in local policy, not response values. Retain
        # them so a private value equal to "owner" cannot invalidate proof IDs.
        proof_identifiers = {"policy_id", "context_id", "rule_id"}
        top_keys = {"endpoint", "operation_id", "check", "verdict", "reason", "evidence", "type", "cwe",
                    "severity", "target_url", "details", "injected_payload"}
        evidence_keys = counts | observations | {
            "decision_evidence", "metrics", "target_url", "visitor_self_url", "observation_group", "shared_observations",
            "reason_category", "property_privacy_pending", "leak_group", "duplicate_of", "rollback_verified",
            "recovery_sent", "safety_signal", "policy_layer", "readback_url", "request_content_type", "verification_scope",
            "shared_observation_refused", *observation_name_lists,
            "snapshot_fields", "ignored_readback_paths", "configured_fields", "tested_fields", "verified_fields",
            "unverified_fields", "cases",
        }
        decision_keys = counts | proof_identifiers | set(enums) | {
            "responses", "role_policy", "field_path", "policy_scope", "private_data_paths", "owner_private_data_paths",
            "matched_private_data_paths", "missing_evidence", "confirmation_signals", "object_access_signals",
            "trusted_resource_id_paths", "shared_resource_identifier_paths", "owner_only_shared_resource_identifier_paths",
            "owner_specific_shared_value_paths", "owner_shared_nonpublic_value_paths",
            "owner_baseline_valid", "resource_bound", "resource_binding_valid", "private_value_identifiable",
            "other_response_valid", "denial_body_clean", "comparison_valid", "anonymous_denial_body_clean",
            "visitor_denial_body_clean", "requires_auth", "expected_public", "privileged_candidate",
            "anonymous_denied", "anonymous_exact_match", "anonymous_value_similarity", "structure_similarity",
            "value_similarity", "exact_value_match", "visitor_self_provided", "visitor_self_exact_match",
            "visitor_self_value_similarity", "visitor_cross_baseline_valid", "visitor_self_baseline_valid",
            "owner_self_distinct", "denial_body_conflict", "anonymous_authentication_violation",
            "anonymous_owner_value_match", "anonymous_owner_identifier_match", "not_found_is_denial",
            "anonymous_without_shared_gateway_header", "subject_denied_with_401", "subject_denial_same_as_anonymous",
        }

        def without_oracle(value: Any) -> Any:
            if isinstance(value, str):
                return re.sub(r"\[(?:UNPARSEABLE (?:BODY|JSON TEXT)|UNSTRUCTURED JSON STRING) OMITTED; sha256=[a-f0-9]{64}\]",
                              REDACTED, value)
            if isinstance(value, dict):
                return {without_oracle(key): without_oracle(item) for key, item in value.items()}
            if isinstance(value, list):
                return [without_oracle(item) for item in value]
            return value

        def business(value: Any) -> Any:
            return without_oracle(sanitizer.payload(value))

        def mapping(source: Any, context: str, depth: int = 0) -> Any:
            if not isinstance(source, dict) or depth > MAX_DEPTH:
                return REDACTED if omit_responses and pending else business(source)
            allowed = (top_keys if context == "record" else evidence_keys if context == "evidence" else
                       decision_keys if context == "decision" else identities if context == "responses" else
                       {"kind", "status_code", "is_auth_denial", "reason"} if context == "assessment" else
                       {"status", "body", "sha256", "truncated", "error"} if context == "observation" else
                       counts | observations | {"field", "readback_field", "persisted", "rollback_verified",
                                                "recovery_sent", "target_url", "readback_url"} if context == "case" else
                       {"required_role", "owner_role", "visitor_role"} if context == "roles" else
                       {"confidence", "similarity"})
            safe: dict[str, Any] = {}
            for index, (key, value) in enumerate(source.items()):
                if index >= MAX_CONTAINER_ITEMS or sanitizer.nodes_remaining <= 0:
                    safe["_truncated_entries"] = len(source) - index
                    break
                if key not in allowed:
                    if omit_responses and pending:
                        # An unclassified extension can contain private values
                        # in either its keys or its contents before any baseline.
                        safe["_omitted_business_evidence"] = True
                    else:
                        safe.update(business({key: value}))
                    continue
                sanitizer.nodes_remaining -= 1
                if key == "evidence" and context == "record":
                    cleaned = mapping(value, "evidence", depth + 1)
                elif key == "decision_evidence" and context == "evidence":
                    cleaned = mapping(value, "decision", depth + 1)
                elif key == "responses" and context == "decision":
                    cleaned = mapping(value, "responses", depth + 1)
                elif key == "role_policy" and context == "decision":
                    cleaned = mapping(value, "roles", depth + 1)
                elif context == "responses" and key in identities:
                    cleaned = mapping(value, "assessment", depth + 1)
                elif context in {"evidence", "case"} and key in observations:
                    cleaned = mapping(value, "observation", depth + 1)
                elif context == "evidence" and key == "cases" and isinstance(value, list):
                    cleaned = [mapping(case, "case", depth + 1) for case in value[:MAX_CONTAINER_ITEMS]]
                elif key == "metrics" and context == "evidence":
                    cleaned = mapping(value, "metrics", depth + 1)
                elif omit_responses and pending and context == "record" and key == "injected_payload":
                    cleaned = REDACTED
                elif omit_responses and pending and key in {"target_url", "visitor_self_url", "readback_url"}:
                    # A future private baseline may match a concrete selector.
                    # No secret list can classify those URLs while still pending.
                    cleaned = None
                elif omit_responses and pending and ((context == "record" and key in {"reason", "details"})
                                                    or (context == "assessment" and key == "reason")):
                    cleaned = "Property privacy boundary: response details omitted"
                elif context == "observation" and key == "sha256":
                    cleaned = None
                elif context == "observation" and key == "body":
                    cleaned = (REDACTED + " BOPLA response omitted" if omit_responses else business(value))
                elif context == "observation" and key == "error" and omit_responses:
                    cleaned = "Transport failed" if value else None
                elif key in enums and isinstance(value, str) and value in enums[key]:
                    cleaned = value
                elif (context == "evidence" and key in observation_name_lists and isinstance(value, list)
                      and all(isinstance(name, str) and name in observation_names for name in value)):
                    cleaned = list(value)
                elif key in counts and type(value) is int and value >= 0:
                    cleaned = value
                elif context in {"observation", "assessment"} and key in {"status", "status_code"} and type(value) is int:
                    cleaned = value
                elif type(value) is bool:
                    cleaned = value
                elif context == "metrics" and key in {"confidence", "similarity"} and type(value) in (int, float):
                    cleaned = value
                elif key in proof_identifiers and isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
                    cleaned = value
                elif key == "reason_category" and isinstance(value, str) and value in reason_categories:
                    cleaned = value
                elif key in {"leak_group", "duplicate_of"} and isinstance(value, str) and re.fullmatch(r"read-leak-\d+", value):
                    cleaned = value
                else:
                    cleaned = business(value)
                safe[key] = cleaned
            return safe

        return mapping(record, "record")


def sanitize_log_text(text: Any) -> str:
    """Escape CR, LF, TAB, and ASCII control characters to prevent log injection and line forgery."""
    if text is None:
        return ""
    s = str(text)
    # Escape common control characters
    s = s.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    # Escape any other control character (0x00 - 0x1f, 0x7f)
    return re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", s)


def safe_diagnostic_value(value: Any, depth: int = 0, secret_values: Iterable[str] = ()) -> str:
    """Format an 'actual' or diagnostic value for safe output without leaking secrets or allowing log injection."""
    if depth > 10:
        return "[DEPTH_LIMIT]"
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
        return str(value)
    if isinstance(value, str):
        sanitized = sanitize_text(value, secret_values=secret_values)
        if any(w in sanitized.lower() for w in ("bearer ", "basic ", "token ", "key ", "cookie:", "session:")):
            sanitized = re.sub(r"(?i)(?<![A-Za-z0-9_])(Bearer|Basic|Token|Key|Session|Cookie:?)\s+[^\s,;]+",
                               r"\1 [REDACTED]", sanitized)
        # Scrub assignments like api_key=xyz or secret=xyz
        sanitized = _SENSITIVE_ASSIGNMENT.sub(lambda m: m.group(1) + "=" + REDACTED, sanitized)
        # Also clean raw JWT
        sanitized = _JWT.sub(r"\1" + REDACTED, sanitized)
        # Limit length to avoid huge log dumps
        truncated = sanitized if len(sanitized) <= 120 else sanitized[:117] + "..."
        return sanitize_log_text(repr(truncated))
    if isinstance(value, dict):
        safe_pairs = []
        for k, v in list(value.items())[:20]:
            k_str = str(k)
            if _is_sensitive_key(k_str):
                safe_pairs.append(f"{sanitize_log_text(repr(k_str))}: '[REDACTED]'")
            else:
                safe_pairs.append(f"{sanitize_log_text(repr(k_str))}: {safe_diagnostic_value(v, depth + 1, secret_values)}")
        if len(value) > 20:
            safe_pairs.append("... [TRUNCATED]")
        return "{" + ", ".join(safe_pairs) + "}"
    if isinstance(value, (list, tuple)):
        is_tuple = isinstance(value, tuple)
        safe_items = []
        for item in value[:20]:
            if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str) and _is_sensitive_key(item[0]):
                safe_items.append(f"({sanitize_log_text(repr(item[0]))}, '[REDACTED]')")
            else:
                safe_items.append(safe_diagnostic_value(item, depth + 1, secret_values))
        if len(value) > 20:
            safe_items.append("... [TRUNCATED]")
        content = ", ".join(safe_items)
        return f"({content})" if is_tuple else f"[{content}]"
    return sanitize_log_text(repr(type(value).__name__))

