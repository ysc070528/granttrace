"""Read identity credentials from environment variables instead of the configuration file.

A string anywhere under ``identities`` may contain ``${NAME}`` references, for example
``"token": "Bearer ${OWNER_TOKEN}"`` or ``"headers": {"X-Api-Key": "${VISITOR_API_KEY}"}``.
They are replaced with the variable's value when the configuration is loaded, before
validation and before any request. ``$${`` writes a literal ``${``.

References are resolved only under ``identities``: credentials belong there, and resource
values, policies and paths stay reviewable in the file. A reference to a variable that is
unset or empty stops the run; messages name the variable, never a value.
"""

from __future__ import annotations

import os
import re
from typing import Any, List, Mapping, Optional, Tuple

__all__ = ["EnvironmentReferenceError", "expand_identity_references", "identity_references"]

_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
# ``$${`` is an escaped literal; ``${NAME}`` is a reference; any other ``${`` is malformed.
_TOKEN = re.compile(r"\$\$\{|\$\{(" + _NAME + r")\}|\$\{")
_MAX_DEPTH = 32


class EnvironmentReferenceError(ValueError):
    """A ``${NAME}`` reference under identities could not be resolved. Names only, never values."""


def _walk(value: Any, path: str, depth: int, found: List[Tuple[str, str]], environ: Optional[Mapping[str, str]],
          problems: List[str]) -> Any:
    if depth > _MAX_DEPTH:
        problems.append(f"a value nested too deeply (in {path})")
        return value
    if isinstance(value, dict):
        return {key: _walk(item, f"{path}.{key}", depth + 1, found, environ, problems) for key, item in value.items()}
    if isinstance(value, list):
        return [_walk(item, f"{path}[{index}]", depth + 1, found, environ, problems)
                for index, item in enumerate(value)]
    if not isinstance(value, str) or "${" not in value:
        return value

    def replace(match: "re.Match[str]") -> str:
        token = match.group(0)
        if token == "$${":
            return "${"
        name = match.group(1)
        if name is None:
            problems.append(f"'${{' must start a reference such as ${{NAME}}; write $${{ for a literal (in {path})")
            return token
        found.append((path, name))
        if environ is None:
            return token
        resolved = environ.get(name)
        if resolved is None:
            problems.append(f"environment variable {name} is not set (in {path})")
            return ""
        if resolved == "":
            problems.append(f"environment variable {name} is empty (in {path})")
        return resolved

    return _TOKEN.sub(replace, value)


def identity_references(config: Any) -> List[Tuple[str, str]]:
    """The ``(configuration path, variable name)`` of every reference under identities."""
    found: List[Tuple[str, str]] = []
    if isinstance(config, dict) and "identities" in config:
        _walk(config["identities"], "identities", 0, found, None, [])
    return found


def expand_identity_references(config: Any, environ: Optional[Mapping[str, str]] = None) -> Any:
    """Return a copy of ``config`` with every ``${NAME}`` under identities replaced from ``environ``.

    ``environ`` defaults to ``os.environ``. A configuration without references is returned
    unchanged (the same object). Raises :class:`EnvironmentReferenceError` naming each unset,
    empty or malformed reference.
    """
    if not isinstance(config, dict) or not isinstance(config.get("identities"), (dict, list)):
        return config
    if "${" not in repr(config["identities"]):
        return config
    found: List[Tuple[str, str]] = []
    problems: List[str] = []
    expanded = _walk(config["identities"], "identities", 0, found, os.environ if environ is None else environ,
                     problems)
    if problems:
        raise EnvironmentReferenceError(
            "cannot resolve environment references in the configuration; no requests were sent: "
            + "; ".join(problems))
    result = dict(config)
    result["identities"] = expanded
    return result
