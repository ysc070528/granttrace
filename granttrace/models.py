"""Small shared data models for transport and scan accounting."""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

# A JSON string, with the colon that follows it when it is an object key, or a brace.
_JSON_KEY_OR_BRACE = re.compile(r'("[^"\\]*(?:\\.[^"\\]*)*")(\s*:)?|[{}]')


def strict_json_loads(text: str) -> Any:
    """Decode JSON without non-standard constants or overflowing floats."""
    def reject_constant(value: str) -> None:
        raise ValueError(f"Non-standard JSON number is not permitted: {value}")

    def finite_float(value: str) -> float:
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("JSON number exceeds the supported finite range")
        return number

    return json.loads(text, parse_constant=reject_constant, parse_float=finite_float)


class _RepeatedKey(ValueError):
    pass


def _unique_object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise _RepeatedKey
        result[name] = value
    return result


def _repeated_key_position(text: str) -> int:
    """Where the first repeated key of a JSON document starts."""
    objects: List[Set[str]] = []
    for token in _JSON_KEY_OR_BRACE.finditer(text):
        if token.group() == "{":
            objects.append(set())
        elif token.group() == "}":
            objects.pop()
        elif token.group(2) is not None:
            name = json.loads(token.group(1))
            if name in objects[-1]:
                return token.start()
            objects[-1].add(name)
    return 0


def unique_json_loads(text: str, **options: Any) -> Any:
    """``json.loads`` that refuses an object with a repeated key.

    Parsers disagree on which of the values counts, and ``json`` silently keeps
    the last one, so the document would not mean what its reader sees. The
    ``JSONDecodeError`` gives the position of the key, not its name.
    """
    try:
        return json.loads(text, object_pairs_hook=_unique_object, **options)
    except _RepeatedKey:
        raise json.JSONDecodeError("Object repeats a key", text, _repeated_key_position(text)) from None


def json_values_equal(left, right) -> bool:
    """Compare JSON without Python's True == 1 / False == 0 coercion."""
    try:
        return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(
            right, sort_keys=True, allow_nan=False
        )
    except (TypeError, ValueError, RecursionError):
        return False


class Verdict(str, Enum):
    CONFIRMED = "CONFIRMED"
    SECURE = "SECURE"
    PUBLIC = "PUBLIC"
    AUTHORIZED = "AUTHORIZED"
    SUSPICIOUS = "SUSPICIOUS"
    INCONCLUSIVE = "INCONCLUSIVE"
    SKIPPED = "SKIPPED"
    ERROR = "ERROR"


@dataclass(frozen=True)
class HTTPResult:
    """One request outcome.

    ``refusal`` is set when the read-only safety policy refused the request
    before it was sent: ``safety_reason`` (equal to ``error``),
    ``safety_signal`` (what the policy recognised) and ``policy_layer`` (which
    layer decided: ``auditor``, ``transport_request``, ``transport_base`` or
    ``transport_guard``). A result with an ``error`` and no ``refusal`` is a
    transport failure. Neither is ever evidence about the target.
    """

    status: int
    body: str
    error: Optional[str] = None
    truncated: bool = False
    headers: Dict[str, str] = field(default_factory=dict)
    refusal: Optional[Dict[str, str]] = None

    def as_tuple(self) -> Tuple[int, str]:
        return self.status, self.body

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 300


STANDARD_HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD", "TRACE")


def parse_operation_key(key: Any) -> Tuple[bool, str, str, str, Optional[str]]:
    """Parse and validate an operation key such as 'PATCH /api/users/{id}'.

    Returns:
        (is_valid, method, path, canonical_key, error_message)
    """
    if not isinstance(key, str):
        return False, "", "", "", f"operation key must be a string, got {type(key).__name__}"

    if key != key.strip():
        return False, "", "", "", "operation key must not contain leading or trailing whitespace"

    parts = key.split(" ")
    if len(parts) != 2:
        return False, "", "", "", "operation key must be '<METHOD> /<path>' separated by a single space"

    raw_method, path = parts[0], parts[1]
    if not raw_method:
        return False, "", "", "", "HTTP method cannot be empty"
    # Enforce uppercase method in configuration
    if raw_method != raw_method.upper():
        return False, "", "", "", f"HTTP method must be uppercase, got '{raw_method}'"

    method = raw_method.upper()
    if method not in STANDARD_HTTP_METHODS:
        return False, "", "", "", f"unsupported HTTP method '{method}', expected one of {list(STANDARD_HTTP_METHODS)}"

    if not path.startswith("/"):
        return False, "", "", "", f"operation path must start with '/', got '{path}'"

    if "?" in path or "#" in path:
        return False, "", "", "", "operation path must not contain query parameters or fragments"

    if any(c in path for c in "\r\n\t "):
        return False, "", "", "", "operation path must not contain whitespace or line breaks"

    canonical_key = f"{method} {path}"
    return True, method, path, canonical_key, None

