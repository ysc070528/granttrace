"""Public Python namespace for GrantTrace.

Existing ``api_sentinel`` and ``core`` imports remain supported across 2.x;
this package provides ``import granttrace`` and ``python -m granttrace``.
"""

from __future__ import annotations

from api_sentinel import build_argument_parser, main
from core import __version__
from core.auditor import APISentinelAuditor
from core.config_validator import ConfigIssue, ConfigValidationResult, ConfigValidator, ValidationSummary

GrantTraceAuditor = APISentinelAuditor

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
