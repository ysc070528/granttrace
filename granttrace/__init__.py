"""GrantTrace: evidence-driven, read-only authorization testing for OpenAPI APIs.

Everything lives under the ``granttrace`` namespace: ``granttrace.cli`` is the
command line, ``granttrace.auditor`` the scan engine and ``granttrace.config_validator``
the offline configuration checks. ``python -m granttrace`` runs the command line.
"""

from __future__ import annotations

from typing import Any

from granttrace._version import __version__

_LAZY_EXPORTS = {
    "APISentinelAuditor": ("granttrace.auditor", "APISentinelAuditor"),
    "GrantTraceAuditor": ("granttrace.auditor", "APISentinelAuditor"),
    "ConfigIssue": ("granttrace.config_validator", "ConfigIssue"),
    "ConfigValidationResult": ("granttrace.config_validator", "ConfigValidationResult"),
    "ConfigValidator": ("granttrace.config_validator", "ConfigValidator"),
    "ValidationSummary": ("granttrace.config_validator", "ValidationSummary"),
    "build_argument_parser": ("granttrace.cli", "build_argument_parser"),
    "main": ("granttrace.cli", "main"),
}

__all__ = [
    "APISentinelAuditor",
    "ConfigIssue",
    "ConfigValidationResult",
    "ConfigValidator",
    "GrantTraceAuditor",
    "ValidationSummary",
    "__version__",
    "build_argument_parser",
    "main",
]


def __getattr__(name: str) -> Any:
    """Import public names on first use, so importing one submodule does not load the command line."""
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module 'granttrace' has no attribute {name!r}")
    from importlib import import_module

    value = getattr(import_module(target[0]), target[1])
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_EXPORTS))
