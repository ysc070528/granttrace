# -*- coding: utf-8 -*-
"""Safety-first API audit orchestration.

Read-only BOLA checks run by default. State-changing mass-assignment checks
require an explicit opt-in and an independent readback mapping. Confirmed
changes are rolled back and the rollback is verified.
"""

from __future__ import annotations

import contextlib
import copy
import ipaddress
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, Iterable, Iterator, List, Mapping, Optional, Pattern, Set, Tuple, Union

from granttrace import __version__
from granttrace.authorization import AuthorizationEvidence
from granttrace.bopla import BOPLAEvidence, validate_bopla_policy
from granttrace.config_validator import ConfigValidator
from granttrace.diff import ResponseDiffEngine
from granttrace.evidence import (
    evidence_body_sha256,
    sanitize_body,
    sanitize_operation_id,
    sanitize_operation_key,
    sanitize_record,
)
from granttrace.transactions import PatchSnapshot, ensure_reversible_merge_patch, get_path, prepare_patch
from granttrace.generator import SmartDataGenerator
from granttrace.identity_auth import identity_isolation_settings
from granttrace.models import HTTPResult, Verdict, json_values_equal, parse_operation_key, strict_json_loads
from granttrace.parser import OpenAPIParser
from granttrace.remote_refs import RemoteRefConfig, RemoteRefError, sanitize_error_message
from granttrace.request_builder import RequestBuilderMixin
from granttrace.results import ResultRecorderMixin
from granttrace.parameters import ParameterSerializationError
from granttrace.scan_safety import (
    CHECKED_METHODS,
    READ_METHODS,
    InvalidHttpMethod,
    canonical_http_method,
    concrete_path_risk,
    concrete_request_risk,
    invalid_method_risk,
    SOURCE_BLANKET,
    SOURCE_METADATA_CLEARANCE,
    SOURCE_OPERATOR,
    read_authorization_key,
    read_decision,
    read_only_body_risk,
    read_clearance,
    read_path_risk,
    relative_request_path,
    target_path_action_segments,
    target_path_authorization_matches,
    target_path_risk,
    target_path_warnings,
    write_method_override_risk,
    unparseable_request_risk,
)
from granttrace.transport import HttpTransport, WriteAuthorization, read_body_risk, refusal_decision

_UNDECLARED_POST_REASON = ("Read-only POST policy blocked a POST that does not route to an operation declared "
                           "read_only: true whose metadata passes the read-only checks; no request was sent")
_UNDOCUMENTED_READ_REASON = ("Read-only safety policy blocked a GET or HEAD request that does not route to a documented "
                             "operation of that method; no request was sent")
_UNAUTHORIZED_WRITE_REASON = ("Write policy blocked a state-changing request: it is sent only with write tests "
                              "enabled, to an allowlisted PATCH or PUT operation below the target, with "
                              "independent state authority; no request was sent")


@dataclass(frozen=True)
class _ReadPolicy:
    """The operator's read authorizations, fixed when the auditor is built (RC-1).

    ``keys`` are canonical ``METHOD /template`` operation keys from read_authorizations; ``blanket``
    is --authorize-unverified-reads (UNKNOWN GET and HEAD operations only).
    """
    keys: FrozenSet[str] = frozenset()
    blanket: bool = False


@dataclass(frozen=True)
class _ReadSafetyCache:
    parser: OpenAPIParser
    # (route, refusal of the documented GET/HEAD operation or None, method, operation key)
    routes: Tuple[Tuple[Pattern[str], Optional[Tuple[Tuple[str, str], ...]], str, str], ...]
    readbacks: Mapping[Tuple[str, str], Mapping[str, Any]]
    # Metadata of the documented POST, PATCH and PUT operations. Their routes are compiled only
    # when a POST or a write is first checked (APISentinelAuditor._method_routes), so a GET-only
    # scan does no extra work.
    others: Tuple[Mapping[str, Any], ...] = ()
    # Documented GET/HEAD templates whose metadata cleared an action homograph or a singular resource
    # name (granttrace.scan_safety.read_clearance); concrete paths keep those literals only.
    clearances: Tuple[str, ...] = ()
    # The read policy decision of every documented GET, HEAD and POST operation, by operation key.
    decisions: Mapping[str, Mapping[str, Any]] = field(default_factory=lambda: MappingProxyType({}))
    policy: _ReadPolicy = field(default_factory=_ReadPolicy)


@dataclass(frozen=True)
class _MethodRoutes:
    snapshot: _ReadSafetyCache
    # Documented POST operations: (route, endpoint metadata, whether its metadata passes read_only_risk,
    # number of path parameters: OpenAPI matches concrete paths before templated ones).
    posts: Tuple[Tuple[Pattern[str], Mapping[str, Any], bool, int], ...]
    # Documented PATCH and PUT operations: (route, operation key).
    writes: Tuple[Tuple[Pattern[str], str], ...]


class APISentinelAuditor(RequestBuilderMixin, ResultRecorderMixin):
    # Both methods require independent actual-state authority. PUT additionally
    # requires an unambiguous full root-document replacement snapshot.
    WRITE_METHODS = {"PATCH", "PUT"}
    AUTH_DENIAL_STATUSES = {401, 403}
    INVALID_TEST_STATUSES = {400, 404, 405, 409, 415, 422}

    def __init__(
        self,
        spec_path: str,
        target_base_url: str,
        max_workers: int = 4,
        request_delay: float = 0.05,
        identities_config: Optional[Dict[str, Any]] = None,
        insecure_ssl: bool = False,
        allow_http: bool = False,
        allow_write_tests: bool = False,
        readback_config: Optional[Dict[str, Any]] = None,
        parameter_values: Optional[Dict[str, Any]] = None,
        write_allowlist: Optional[Iterable[str]] = None,
        request_timeout: float = 6.0,
        max_response_bytes: int = 1024 * 1024,
        include_sensitive_evidence: bool = False,
        bola_config: Optional[Dict[str, Any]] = None,
        bopla_config: Optional[Dict[str, Any]] = None,
        remote_ref_config: Optional[RemoteRefConfig] = None,
        offline: bool = False,
        allow_action_target_path: Union[bool, str] = False,
        read_authorizations: Optional[Iterable[str]] = None,
        authorize_unverified_reads: bool = False,
        identity_isolation: Optional[Dict[str, Any]] = None,
        trust_env_proxy: bool = False,
    ) -> None:
        self._validate_target(target_base_url, allow_http)
        # RC-2: every request of a scan is sent below the target, and its own path is not read as data
        # on each request, so a target whose path names an action in any segment
        # (http://host/admin/impersonate, http://host/admin/reset/api/v1) is refused unless the
        # operator authorizes exactly that path.
        target_authorized = target_path_authorization_matches(str(target_base_url), allow_action_target_path)
        if target_path_risk(str(target_base_url)) is not None and not target_authorized:
            raise ValueError(
                "The target URL's own path names a state-changing action in at least one segment; every request "
                "would be sent below it. Use a target without that path, or authorize exactly that path with "
                "allow_action_target_path='<target path>' (CLI: --allow-action-target-path <target path>) only "
                "after confirming that it is a read-only prefix")
        self.allow_action_target_path = bool(target_authorized)
        # The operator's exception for the target path, recorded in the plan and the report (RC-2, RC-3).
        segments = target_path_action_segments(str(target_base_url)) if target_authorized else []
        self.target_path_authorization: Optional[Dict[str, Any]] = {
            "authorization_source": "operator_authorization",
            "scope": "exact_path" if isinstance(allow_action_target_path, str) else "configured_target",
            "action_segments": segments,
            "covers": "target base path only; operation paths and every other request signal are still checked",
        } if segments else None
        self.remote_ref_config = remote_ref_config
        self.offline = bool(offline)
        self.parser = OpenAPIParser(spec_path, remote_ref_config=remote_ref_config, offline=self.offline)
        self.parser.get_security_schemes()  # Validate authentication before identity checks or transport.
        self.target_base_url = target_base_url.rstrip("/")
        self.max_workers = max(1, int(max_workers))
        self._read_safety_cache_lock = threading.Lock()
        self._read_policy = self._read_policy_from(read_authorizations, authorize_unverified_reads)
        self.read_authorizations: FrozenSet[str] = self._read_policy.keys
        self.authorize_unverified_reads: bool = self._read_policy.blanket
        self._read_safety_cache = self._build_read_safety_cache(self.parser, self._read_policy)
        self._transport = HttpTransport(
            request_delay=max(0.0, float(request_delay)),
            request_timeout=max(0.1, float(request_timeout)),
            max_response_bytes=max(1024, int(max_response_bytes)),
            insecure_ssl=bool(insecure_ssl),
            # The transport always applies the base concrete-request policy
            # below the configured target to the request it is about to send;
            # the auditor's specification-aware decision is added on top.
            base_url=self.target_base_url,
            request_guard=self._transport_request_risk,
            allow_action_base_path=bool(target_authorized),
            # Fixed with the specification the auditor starts with; a replaced parser can only refuse
            # more at the auditor's own layer.
            read_clearances=self._read_safety_cache.clearances,
            # The POST declaration, checked by a method a subclass cannot override (R-5).
            post_guard=self.__post_transport_gate,
            # The read policy decision (RC-1), checked by a method a subclass cannot override.
            read_guard=self.__read_transport_gate,
            trust_env_proxy=bool(trust_env_proxy),
        )
        self.trust_env_proxy = bool(trust_env_proxy)
        self.insecure_ssl = bool(insecure_ssl)
        self.allow_write_tests = bool(allow_write_tests)
        self.include_sensitive_evidence = bool(include_sensitive_evidence)
        def _canonical_op_key(k: Any) -> str:
            if not isinstance(k, str):
                return str(k)
            parts = k.strip().split()
            if len(parts) == 2:
                return f"{parts[0]} {parts[1]}"
            return k.strip()

        self.readback_config = {
            _canonical_op_key(k): v
            for k, v in (readback_config or {}).items()
        }
        self.parameter_values = {
            _canonical_op_key(k): v
            for k, v in (parameter_values or {}).items()
        }
        self.bola_config = {
            _canonical_op_key(k): v
            for k, v in (bola_config or {}).items()
        }
        self.bopla_config = dict(bopla_config or {})
        self._bopla_local = threading.local()
        self._bopla_leak_groups: Dict[Tuple[Any, ...], str] = {}
        self._bopla_resource_groups: Dict[Tuple[Any, ...], int] = {}
        self._bopla_secret_values: set[str] = set()
        self.write_allowlist = set()
        for item in write_allowlist or []:
            c_key = _canonical_op_key(item)
            is_valid, method, path, canonical, err_msg = parse_operation_key(c_key)
            if not is_valid or method not in self.WRITE_METHODS:
                raise ValueError("write_allowlist entries must be 'PATCH /case-sensitive-path' or 'PUT /case-sensitive-path'")
            self.write_allowlist.add(canonical)
        self._writes_halted_reason: Optional[str] = None

        self._result_lock = threading.Lock()
        # Requests the transport sent, by documented read operation (RC-3: unverified sends are itemized).
        self._operation_sends: Dict[str, int] = {}
        self._write_lock = threading.RLock()
        self._request_accounting = threading.local()
        self._resource_locks: Dict[str, threading.Lock] = {}
        self._resource_locks_guard = threading.Lock()

        # Headers the operator authorizes two identities to share (identity_isolation.shared_gateway_headers).
        # A malformed setting authorizes nothing and stops construction, as configuration validation does.
        shared_headers, isolation_issues = identity_isolation_settings(identity_isolation)
        if isolation_issues:
            raise ValueError("; ".join(f"{path}: {message}" for path, message in isolation_issues))
        self._shared_gateway_headers = shared_headers
        self.identities = identities_config or {
            "owner": {
                "id": "1001",
                "token": "Bearer TOKEN_ALICE_OWNER_1001",
                "parameters": {"user_id": "1001"},
            },
            "visitor": {
                "id": "1002",
                "token": "Bearer TOKEN_BOB_VISITOR_1002",
                "parameters": {"user_id": "1002"},
            },
            "anonymous": {"id": None, "token": None, "parameters": {}},
        }
        self._validate_identities()
        configured_secrets = frozenset(self._collect_auth_secret_values())
        self._configured_secrets: FrozenSet[str] = configured_secrets
        self._secret_values: Set[str] = set(configured_secrets) | self._collect_sensitive_config_values()
        self._auth_parser = self.parser
        self._auth_parser_lock = threading.Lock()
        # Operations whose requests carried a value generated anew for every scan (see volatile_operations).
        self._volatile_operations: Set[str] = set()

        self.findings: List[Dict[str, Any]] = []
        self.results: List[Dict[str, Any]] = []
        # Operation key -> role cells; written under the result lock, reported sanitized.
        self.rbac_matrix: Dict[str, Dict[str, Any]] = {}
        self.stats: Dict[str, Any] = {
            "total_endpoints": 0,
            "total_checks": 0,
            "audited_count": 0,
            "conclusive_count": 0,
            "attempted_endpoints": 0,
            "conclusive_endpoints": 0,
            "confirmed": 0,
            "bola_confirmed": 0,
            "mass_assignment_confirmed": 0,
            "broken_auth_confirmed": 0,
            "bfla_confirmed": 0,
            "transport_attempts": 0,
            "http_requests_sent": 0,
            "rate_limit_retries": 0,
            "public_endpoints": 0,
            "authorized_endpoints": 0,
            "secure_endpoints": 0,
            "suspicious_count": 0,
            "inconclusive_count": 0,
            "skipped_count": 0,
            "error_count": 0,
            "raw_filtered_count": 0,
            "coverage_pct": 0.0,
            "conclusive_coverage_pct": 0.0,
        }
        self._method_route_cache: Optional[_MethodRoutes] = None

    @staticmethod
    def _validate_target(target: str, allow_http: bool) -> None:
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("target must be an absolute http:// or https:// URL")
        if parsed.username or parsed.password:
            raise ValueError("credentials must not be embedded in the target URL")
        if parsed.query or parsed.fragment:
            raise ValueError("target must be a base URL without query parameters or fragments")
        if parsed.scheme == "http" and not allow_http:
            hostname = parsed.hostname.lower()
            is_loopback = hostname == "localhost"
            if not is_loopback:
                try:
                    is_loopback = ipaddress.ip_address(hostname).is_loopback
                except ValueError:
                    is_loopback = False
            if not is_loopback:
                raise ValueError("plain HTTP is allowed only for loopback targets; use --allow-http to opt in")

    @property
    def request_delay(self) -> float:
        return self._transport.request_delay

    @property
    def request_timeout(self) -> float:
        return self._transport.request_timeout

    @property
    def max_response_bytes(self) -> int:
        return self._transport.max_response_bytes

    def secret_values(self) -> FrozenSet[str]:
        """Return the secret values published so far, for redacting output.

        The set grows while a scan discovers secrets, so callers take a new
        snapshot after the scan. The published set is only ever replaced,
        never mutated, so reading it needs no lock.
        """
        return frozenset(self._secret_values)

    def volatile_operations(self) -> FrozenSet[str]:
        """Operations audited by run() whose requests carried a value that differs on every scan.

        The scanner generates a random UUID or the current date or time for a
        parameter without a configured value. Evidence and configuration cannot
        show that two scans sent the same request, so the comparison context
        leaves out their resources fingerprint; parameter_values pins such a
        value.
        """
        with self._result_lock:
            return frozenset(self._volatile_operations)

    @contextlib.contextmanager
    def _tracking_generated_values(self, ep: Dict[str, Any]) -> Iterator[None]:
        with SmartDataGenerator.track_generated_values() as names:
            try:
                yield
            finally:
                if names:
                    with self._result_lock:
                        self._volatile_operations.add(self._operation_key(ep))

    def config_secret_values(self) -> FrozenSet[str]:
        """Return the immutable snapshot of configuration-derived authentication secrets.

        Unlike ``secret_values()``, this snapshot never absorbs live HTTP response
        values discovered during a scan, so configuration fingerprints remain
        stable when server responses change.
        """
        self._ensure_parser_auth()
        current = frozenset(self._collect_auth_secret_values())
        if not current <= self._configured_secrets:
            with self._result_lock:
                self._configured_secrets = self._configured_secrets | current
                self._secret_values = self._secret_values | current
        return current

    def _publish_secret_values(self, values: Set[str]) -> None:
        """Replace the published secret set; never mutate a shared snapshot.

        Workers iterate ``_secret_values`` without a lock while recording
        evidence, and ``_read_observation`` replaces it under the result lock.
        An unlocked in-place ``add`` could raise during that iteration or land
        in a set that was already replaced, losing a value from redaction.
        """
        if not values or values <= self._secret_values:
            return
        with self._result_lock:
            self._secret_values = self._secret_values | values
            if self.bopla_config:
                self._redact_property_history()
            else:
                for collection in (self.results, self.findings):
                    for record in collection:
                        has_ep, keep_ep = "endpoint" in record, record.get("endpoint")
                        has_op_id, keep_op_id = "operation_id" in record, record.get("operation_id")
                        safe = sanitize_record(record, self.include_sensitive_evidence, self._secret_values,
                                               credential_values=self._configured_secrets)
                        if isinstance(safe, dict):
                            if has_ep:
                                safe["endpoint"] = keep_ep
                            if has_op_id:
                                safe["operation_id"] = keep_op_id
                        self._replace_evidence_in_place(record, safe)

    def _ensure_parser_auth(self) -> None:
        # Replacing the parser is supported only between scans. Publish its
        # authentication state after validation, including for direct requests.
        if self._auth_parser is self.parser:
            return
        with self._auth_parser_lock:
            parser = self.parser
            if self._auth_parser is parser:
                return
            parser.get_security_schemes()
            self._validate_identities()
            auth_secrets = self._collect_auth_secret_values()
            sensitive_cfg = self._collect_sensitive_config_values()
            configured_secrets = frozenset(self._configured_secrets.union(auth_secrets))
            secrets = self._secret_values.union(auth_secrets).union(sensitive_cfg)
            with self._result_lock:
                self._configured_secrets = configured_secrets
                self._secret_values = secrets
                # A previously ordinary value may now be an authentication
                # secret. Scrub earlier observations and retained aliases too.
                if self.bopla_config:
                    for collection in (self.results, self.findings):
                        for record in collection:
                            if isinstance(record.get("endpoint"), str):
                                record["endpoint"] = sanitize_operation_key(record["endpoint"], configured_secrets)
                            if "operation_id" in record:
                                record["operation_id"] = sanitize_operation_id(
                                    record["operation_id"], configured_secrets
                                )
                    self._redact_property_history()
                else:
                    for collection in (self.results, self.findings):
                        for record in collection:
                            has_ep = isinstance(record.get("endpoint"), str)
                            keep_ep = sanitize_operation_key(record["endpoint"], configured_secrets) if has_ep else None
                            has_op_id = "operation_id" in record
                            keep_op_id = (
                                sanitize_operation_id(record["operation_id"], configured_secrets)
                                if has_op_id
                                else None
                            )
                            safe = sanitize_record(record, self.include_sensitive_evidence, secrets,
                                                   credential_values=configured_secrets)
                            if isinstance(safe, dict):
                                if has_ep:
                                    safe["endpoint"] = keep_ep
                                if has_op_id:
                                    safe["operation_id"] = keep_op_id
                            self._replace_evidence_in_place(record, safe)
            self._auth_parser = parser

    @staticmethod
    def _read_policy_from(read_authorizations: Optional[Iterable[str]], blanket: bool) -> _ReadPolicy:
        """The operator's read authorizations as canonical operation keys; a malformed entry is an error."""
        if read_authorizations is None:
            entries: List[Any] = []
        elif not isinstance(read_authorizations, (list, tuple, set, frozenset)):
            raise ValueError("read_authorizations must be a list of 'GET /path', 'HEAD /path' or 'POST /path' strings")
        else:
            entries = list(read_authorizations)
        keys = []
        for entry in entries:
            key = read_authorization_key(entry)
            if key is None:
                raise ValueError("read_authorizations must be a list of 'GET /path', 'HEAD /path' or "
                                 "'POST /path' strings")
            keys.append(key)
        return _ReadPolicy(frozenset(keys), bool(blanket))

    @staticmethod
    def _build_read_safety_cache(parser: OpenAPIParser, policy: Optional[_ReadPolicy] = None) -> _ReadSafetyCache:
        policy = policy or _ReadPolicy()
        routes = []
        others: List[Mapping[str, Any]] = []
        readbacks: Dict[Tuple[str, str], Mapping[str, Any]] = {}
        clearances: List[str] = []
        decisions: Dict[str, Mapping[str, Any]] = {}
        for endpoint in parser.get_endpoints():
            method, path = endpoint["method"], endpoint["path"]
            shape = re.sub(r"\{[^}]+\}", "{}", path)
            metadata = {key: endpoint[key] for key in (
                "method", "path", "operation_id", "summary", "description", "spec_version", "parameters"
            )}
            readbacks.setdefault((method, shape), MappingProxyType(metadata))
            key = f"{method} {path}"
            if method in {"GET", "HEAD", "POST"}:
                decision = read_decision(endpoint, authorized=key in policy.keys, blanket=policy.blanket)
                decisions.setdefault(key, MappingProxyType(decision))
            if method in {"GET", "HEAD"}:
                pattern = re.escape(path)
                pattern = re.sub(r"\\\{[^}]+\\\}", r"[^/]+", pattern)
                # A documented read whose decision refuses (WRITE not released, UNKNOWN not authorized)
                # refuses every concrete request that may route to it.
                risk = None if decision["allowed"] else decision["risk"]
                routes.append((re.compile(pattern), tuple(risk.items()) if risk else None, method, key))
                cleared = read_clearance(endpoint) if decision["risk_class"] == "READ" else None
                if cleared is not None:
                    clearances.append(cleared)
                if decision["operator_clearance"]:
                    clearances.append(decision["operator_clearance"])
            if method == "POST" or method in APISentinelAuditor.WRITE_METHODS:
                others.append(MappingProxyType(metadata))
        return _ReadSafetyCache(parser, tuple(routes), MappingProxyType(readbacks), tuple(others),
                                tuple(dict.fromkeys(clearances)), MappingProxyType(decisions), policy)

    def _method_routes(self) -> _MethodRoutes:
        """The POST and write routes of the current parser snapshot, compiled once on first use."""
        snapshot = self._read_safety_snapshot()
        cached = self._method_route_cache
        if cached is not None and cached.snapshot is snapshot:
            return cached
        with self._read_safety_cache_lock:
            cached = self._method_route_cache
            if cached is None or cached.snapshot is not snapshot:
                posts: List[Tuple[Pattern[str], Mapping[str, Any], bool, int]] = []
                writes: List[Tuple[Pattern[str], str]] = []
                for endpoint in snapshot.others:
                    pattern = re.compile(re.sub(r"\\\{[^}]+\\\}", r"[^/]+", re.escape(endpoint["path"])))
                    if endpoint["method"] == "POST":
                        decision = snapshot.decisions.get(f"POST {endpoint['path']}")
                        posts.append((pattern, endpoint, bool(decision and decision["allowed"]),
                                      len(re.findall(r"\{[^}]+\}", endpoint["path"]))))
                    else:
                        writes.append((pattern, f"{endpoint['method']} {endpoint['path']}"))
                cached = _MethodRoutes(snapshot, tuple(posts), tuple(writes))
                self._method_route_cache = cached
            return cached

    def _read_safety_snapshot(self) -> _ReadSafetyCache:
        # Specifications and references are load-once parser snapshots. Replacing
        # the parser explicitly reloads safety metadata; arbitrary in-place edits
        # of raw_spec are not a supported reload mechanism.
        cache = self._read_safety_cache
        if cache.parser is self.parser:
            return cache
        with self._read_safety_cache_lock:
            if self._read_safety_cache.parser is not self.parser:
                replacement = self._build_read_safety_cache(self.parser, self._read_policy)
                self._read_safety_cache = replacement
            return self._read_safety_cache

    def _relative_request_path(self, url: str) -> str:
        return relative_request_path(url, self.target_base_url)

    def _read_decision(self, ep: Mapping[str, Any]) -> Mapping[str, Any]:
        """The read policy decision for one operation (RC-1): the documented one, or computed for ``ep``."""
        snapshot = self._read_safety_snapshot()
        key = f"{str(ep.get('method', '')).upper()} {ep.get('path', '')}"
        documented = snapshot.decisions.get(key)
        if documented is not None:
            return documented
        return read_decision(dict(ep), authorized=key in snapshot.policy.keys, blanket=snapshot.policy.blanket)

    _UNVERIFIED_SOURCES = (SOURCE_OPERATOR, SOURCE_BLANKET, SOURCE_METADATA_CLEARANCE)

    def read_authorization_record(self) -> Dict[str, Any]:
        """The read policy decision of every documented read operation, for the plan and the report (RC-3).

        Each GET/HEAD operation, and each POST declared read_only: true, is listed with its
        ``risk_class`` (WRITE, READ, UNKNOWN), whether the policy allows it and, when it does, its
        ``authorization_source``: policy:read_evidence, specification_metadata_clearance,
        operator_authorization or operator_blanket. ``unverified_authorized`` itemizes every
        operation allowed without the policy's own read evidence (an operator authorization, the
        blanket authorization or a specification metadata clearance) with the number of requests the
        transport attempted for it. Operation keys and fixed codes only; no metadata text is echoed.
        """
        snapshot = self._read_safety_snapshot()
        with self._result_lock:
            sends = dict(self._operation_sends)
        operations: List[Dict[str, Any]] = []
        raw_keys: List[str] = []
        for key in sorted(snapshot.decisions):
            decision = snapshot.decisions[key]
            method, _, path = key.partition(" ")
            if method == "POST" and not self._is_read_only_post({"method": "POST", "path": path}):
                continue
            item: Dict[str, Any] = {"endpoint": sanitize_operation_key(key, self._configured_secrets),
                                    "risk_class": decision["risk_class"],
                                    "allowed": bool(decision["allowed"]), "evidence": decision["evidence"]}
            if decision["allowed"]:
                item["authorization_source"] = decision["authorization_source"]
            else:
                item["safety_signal"] = (decision.get("risk") or {}).get("safety_signal", "unspecified")
            if decision["authorization_ineffective"]:
                item["authorization_ineffective"] = True
            operations.append(item)
            raw_keys.append(key)
        unverified = [{"endpoint": item["endpoint"], "authorization_source": item["authorization_source"],
                       "requests_attempted": sends.get(raw, 0)}
                      for item, raw in zip(operations, raw_keys)
                      if item.get("authorization_source") in self._UNVERIFIED_SOURCES]
        return {
            "policy": ("READ needs consistent read evidence; UNKNOWN is refused unless the operator authorizes it; "
                       "no authorization releases a path, query, body or method signal"),
            "specification_metadata_trust": ("untrusted semantic evidence, not a verified proof that an operation "
                                             "has no side effects"),
            "blanket_authorization": bool(snapshot.policy.blanket),
            "operator_authorizations": sorted(sanitize_operation_key(key, self._configured_secrets)
                                              for key in snapshot.policy.keys),
            "unmatched_operator_authorizations": sorted(sanitize_operation_key(key, self._configured_secrets)
                                                        for key in snapshot.policy.keys
                                                        if key not in snapshot.decisions),
            "operations": operations,
            "unverified_authorized": unverified,
        }

    def _operation_read_risk(self, ep: Mapping[str, Any]) -> Optional[Dict[str, str]]:
        """The refusal of one read operation under the read policy, or None when it may be read."""
        decision = self._read_decision(ep)
        return None if decision["allowed"] else dict(decision["risk"])

    def _request_risk(self, method: str, url: str) -> Optional[Dict[str, str]]:
        """The concrete-request check for every method, the one the CLI's scan relies on.

        A method that is not a single valid method token is refused; any other
        method is decided in its canonical spelling, the one that is sent. A
        POST must route to an operation declared ``read_only: true`` whose
        metadata passes the read-only checks, and a PATCH or PUT must pass the
        write gates; every other method is refused, as the CLI never sends it.
        """
        try:
            method = canonical_http_method(method)
        except InvalidHttpMethod:
            return invalid_method_risk()
        if method == "POST":
            # Only operator-declared read-only POSTs reach transport. Their
            # concrete path, including filled values, must not be ambiguous or
            # name a mutation (/documents/delete via an {id} value).
            return (concrete_request_risk("POST", url, self.target_base_url)
                    or self._post_declaration_risk(url))
        if method in READ_METHODS:
            return self._read_request_risk(method, url)
        return self._write_request_risk(method, url)

    def _target_path(self, url: str) -> Optional[str]:
        """The path of ``url`` below the configured target, or None when ``url`` is not below it."""
        try:
            parts = urllib.parse.urlsplit(url)
            target = urllib.parse.urlsplit(self.target_base_url)
            if (parts.scheme.lower(), parts.netloc.lower()) != (target.scheme.lower(), target.netloc.lower()):
                return None
        except (AttributeError, TypeError, ValueError):
            return None
        base_path = target.path.rstrip("/")
        path = parts.path or "/"
        if not base_path:
            return path
        if path == base_path:
            return "/"
        return path[len(base_path):] if path.startswith(base_path + "/") else None

    def _post_declaration_risk(self, url: str) -> Optional[Dict[str, str]]:
        """The POST declaration check; see ``__post_declaration_gate``, which the request path calls itself."""
        return self.__post_declaration_gate(url)

    def __post_transport_gate(self, method: str, url: str) -> Optional[Dict[str, str]]:
        return self.__post_declaration_gate(url) if method == "POST" else None

    def __read_transport_gate(self, method: str, url: str) -> Optional[Dict[str, str]]:
        return self.__read_policy_gate(method, url)

    def __read_policy_gate(self, method: str, url: str) -> Optional[Dict[str, str]]:
        """The read policy decision of this class (RC-1), whatever a subclass overrides.

        Called by _http_request and given to the transport as its read_guard: overriding
        _request_risk, _transport_request_risk or _read_request_risk cannot open an UNKNOWN or
        refused documented read. Like the POST gate, this covers the supported extension points and
        is no defence against arbitrary code running in the same process. A method other than GET or
        HEAD gets no read decision (_read_request_risk returns None for it).
        """
        return APISentinelAuditor._read_request_risk(self, method, url)

    @staticmethod
    def _route_specificity(path_template: str) -> Tuple[int, int, str]:
        params = len(re.findall(r"\{[^}]+\}", path_template))
        literals = len(re.sub(r"\{[^}]+\}", "", path_template))
        return params, -literals, path_template

    def _operation_key_for(self, method: str, url: str) -> Optional[str]:
        """The documented operation a sent request routes to (for the per-operation send record), or None."""
        path = APISentinelAuditor._target_path(self, url)
        if path is None:
            return None
        try:
            decoded = urllib.parse.unquote(path, errors="strict")
        except (TypeError, ValueError):
            decoded = path
        readings = (path,) if decoded == path else (path, decoded)
        if method in READ_METHODS:
            snapshot = self._read_safety_snapshot()
            for candidate in (method, "GET") if method == "HEAD" else (method,):
                matched_reads = [
                    (APISentinelAuditor._route_specificity(key.partition(" ")[2]), key)
                    for pattern, _, route_method, key in snapshot.routes
                    if route_method == candidate and any(pattern.fullmatch(reading) for reading in readings)
                ]
                if matched_reads:
                    return min(matched_reads)[1]
            return None
        if method == "POST":
            matched_posts = [
                (APISentinelAuditor._route_specificity(str(endpoint["path"])), f"POST {endpoint['path']}")
                for pattern, endpoint, _, _ in self._method_routes().posts
                if any(pattern.fullmatch(reading) for reading in readings)
            ]
            if matched_posts:
                return min(matched_posts)[1]
        return None

    def _note_operation_send(self, method: str, url: str) -> None:
        """Count one request the transport sent for its documented read operation (RC-3 report)."""
        try:
            key = self._operation_key_for(method, url)
        except Exception:
            key = None
        if key is None:
            return
        with self._result_lock:
            self._operation_sends[key] = self._operation_sends.get(key, 0) + 1

    def __post_declaration_gate(self, url: str) -> Optional[Dict[str, str]]:
        """Refuse a POST unless every reading of its path is owned by declared, safe operations only.

        The path is read as sent and once decoded, as a router and a handler may read it.
        For each reading, the owners are the documented POST operations whose template
        matches it with the fewest path parameters (OpenAPI matches a concrete path before a
        templated one). Every reading must have owners, and every owner must be declared
        ``read_only: true`` with metadata that passes the read-only checks; otherwise the
        route that receives the request is uncertain or undeclared and the POST is refused.
        The declaration is read when the request is made, as the scan reads it; the
        documented operations come from the parser snapshot.
        """
        refusal = {"safety_reason": _UNDECLARED_POST_REASON, "safety_signal": "post_read_only_declaration"}
        # The helpers are this class's own: the name-mangled gate is called by _http_request and by the
        # transport, so overriding _request_risk, _transport_request_risk or _post_declaration_risk
        # (or these helpers) cannot open an undeclared POST. This covers the supported extension
        # points; it is no defence against arbitrary code running in the same process.
        path = APISentinelAuditor._target_path(self, url)
        if path is None:
            return refusal
        try:
            readings = {path, urllib.parse.unquote(path, errors="strict")}
        except (TypeError, ValueError):
            return refusal
        posts = APISentinelAuditor._method_routes(self).posts
        for reading in readings:
            matched = [(endpoint, safe, parameters) for pattern, endpoint, safe, parameters in posts
                       if pattern.fullmatch(reading)]
            if not matched:
                return refusal
            fewest = min(parameters for _, _, parameters in matched)
            if not all(safe and APISentinelAuditor._is_read_only_post(self, dict(endpoint))
                       for endpoint, safe, parameters in matched if parameters == fewest):
                return refusal
        return None

    def _write_request_risk(self, method: str, url: str) -> Optional[Dict[str, str]]:
        """Refuse a state-changing request unless every write gate holds for this exact request.

        The gates are the CLI's: write tests enabled, a PATCH or PUT whose URL lies
        below the target and whose path, as sent and once decoded, routes only to
        an allowlisted operation of that method, and independent state authority.
        A refusal names no method, URL or operation.
        """
        refusal = {"safety_reason": _UNAUTHORIZED_WRITE_REASON, "safety_signal": "write_authorization"}
        if method not in self.WRITE_METHODS or not self.allow_write_tests or not self._has_patch_state_authority():
            return refusal
        if write_method_override_risk(method, url) is not None:
            return refusal  # ?_method=DELETE on an allowlisted PATCH asks for another method
        path = self._target_path(url)
        if path is None:
            return refusal
        try:
            if read_path_risk(urllib.parse.urlsplit(url)._replace(query="", fragment="").geturl()):
                return refusal
            decoded = urllib.parse.unquote(path, errors="strict")
        except (AttributeError, TypeError, ValueError):
            return refusal
        routes = self._method_routes().writes
        for candidate in (path, decoded):
            keys = {key for pattern, key in routes if key.startswith(method + " ") and pattern.fullmatch(candidate)}
            if not keys or not keys <= self.write_allowlist:
                return refusal
        return None

    def _transport_request_risk(self, method: str, url: str) -> Optional[Dict[str, str]]:
        """The auditor's additional check at the transport: the same decision as ``_request_risk``.

        The transport always applies the base concrete-request policy itself
        (granttrace.scan_safety, below the configured target) and asks this method
        only for further refusals. That adds the specification-aware decisions,
        such as a documented template whose metadata names a write. A subclass
        that overrides the auditor's policy methods changes this additional
        layer only; it cannot switch the base policy off.
        """
        return self._request_risk(method, url)

    def _read_request_risk(self, method: str, url: str) -> Optional[Dict[str, str]]:
        """Check one concrete GET/HEAD request before transport or write baselines.

        Two independent decisions are made and any refusal wins. The documented
        templates the concrete path may route to contribute their metadata
        risk; the concrete path itself, with its filled values, is always
        checked as well. A template whose own metadata is safe never certifies
        the values filled into it: ``GET /reports/{kind}`` sent as
        ``/reports/delete`` gets the decision of the literal path. A method that
        is not a single valid method token is refused.
        """
        try:
            method = canonical_http_method(method)
        except InvalidHttpMethod:
            return invalid_method_risk()
        if method not in READ_METHODS:
            return None
        # Inspect the entire concrete URL, including the target prefix, first.
        # A URL that cannot be parsed is refused rather than sent.
        try:
            ambiguity = read_path_risk(url)
            if ambiguity:
                return ambiguity
            fallback_path = self._relative_request_path(url)
        except (AttributeError, TypeError, ValueError):
            return unparseable_request_risk()
        request_path = APISentinelAuditor._target_path(self, url)
        if request_path is None:
            return concrete_path_risk(method, fallback_path) or {
                "safety_reason": _UNDOCUMENTED_READ_REASON,
                "safety_signal": "undocumented_read",
            }
        request_paths = {request_path, urllib.parse.unquote(request_path)}
        # Some routers ignore trailing slashes or matrix suffixes. These
        # candidates can add a risky template match, never certify a request.
        risk_paths = set(request_paths)
        risk_paths.update(path.rstrip("/") or "/" for path in request_paths)
        for path in request_paths:
            if ";" in path:
                parts = [part.split(";", 1)[0] for part in path.split("/")]
                risk_paths.add("/" + "/".join(part for part in parts if part))
        snapshot = self._read_safety_snapshot()
        for pattern, risk, _, _ in snapshot.routes:
            if risk and any(pattern.fullmatch(path) for path in risk_paths):
                return dict(risk)
        # RC-1: a read is sent only to a documented operation whose decision allows it (READ evidence
        # or an operator authorization): a GET to a documented GET, a HEAD to a documented GET or HEAD
        # (HTTP defines HEAD as GET without the body). A URL that routes to no documented operation has
        # no read evidence at all and is refused like an UNKNOWN operation.
        owners = {"GET", "HEAD"} if method == "HEAD" else {method}
        if not any(route_method in owners and pattern.fullmatch(path)
                   for pattern, _, route_method, _ in snapshot.routes for path in request_paths):
            readback = APISentinelAuditor._configured_readback_risk(self, method, request_paths)
            if readback is not None:
                return readback
        return concrete_path_risk(method, request_path, read_clearances=snapshot.clearances)

    def _configured_readback_risk(self, method: str, request_paths: Set[str]) -> Optional[Dict[str, str]]:
        """The decision for a GET that routes to no documented operation (RC-1 route ownership).

        It is owned only by a GET readback template the operator configured (readbacks.<op>.path),
        which the gated write flow reads; that readback still gets its own read policy decision (an
        undocumented one has no read evidence: UNKNOWN). Any other undocumented read is refused.
        """
        refusal = {"safety_reason": _UNDOCUMENTED_READ_REASON, "safety_signal": "undocumented_read"}
        if method != "GET":
            return refusal
        for mapping in self.readback_config.values():
            if not isinstance(mapping, dict) or str(mapping.get("method", "GET")).upper() != "GET":
                continue
            template = mapping.get("path")
            if not isinstance(template, str) or not template.startswith("/"):
                continue
            pattern = re.compile(re.sub(r"\\\{[^}]+\\\}", r"[^/]+", re.escape(template)))
            if any(pattern.fullmatch(path) for path in request_paths):
                decision = self._read_decision(self._readback_endpoint({}, mapping))
                return None if decision["allowed"] else dict(decision["risk"])
        return refusal

    def _http_request(
        self,
        method: str,
        url: str,
        data: Optional[Any] = None,
        identity_name: str = "anonymous",
        content_type: str = "application/json",
        headers: Optional[Dict[str, str]] = None,
    ) -> HTTPResult:
        """Send one request; every request the auditor makes passes through here.

        This applies the read-safety check (GET/HEAD, which never carry a body;
        a POST must route to an operation declared read-only), the write gates
        (a PATCH or PUT is sent only with write tests enabled, to an allowlisted
        operation below the target, with independent state authority, and then
        with its own single-use ``WriteAuthorization``; any other method is
        refused), request accounting and the bounded rate-limit retry for
        GET/HEAD; a POST or a write is never retried. Tests and the bundled demo
        replace it to answer without a network. Together with
        ``_authoritative_patch_state`` it is a supported extension point: both
        keep their names and signatures. The method is checked and sent in its
        canonical spelling; one that is not a single valid method token is
        refused. The transport applies the base policy and the write
        authorization again on every attempt it sends, so an override that skips
        this method's check still cannot send a request that policy refuses.
        """
        self._ensure_parser_auth()
        self._observation_batch_boundary()
        if getattr(self._request_accounting, "attempts", None) is None:
            self._request_accounting.attempts = 0
        try:
            method = canonical_http_method(method)
        except InvalidHttpMethod:
            return self._policy_refused(invalid_method_risk())
        if method in READ_METHODS and data is not None:
            return self._policy_refused(read_body_risk())
        risk = self._request_risk(method, url)
        if risk:
            return self._policy_refused(risk)
        if method in READ_METHODS:
            # The read policy decision is this class's own, whatever _request_risk returned (RC-1).
            gated = self.__read_policy_gate(method, url)
            if gated:
                return self._policy_refused(gated)
        if method == "POST":
            # The declaration is this class's own decision, whatever _request_risk returned (R-5).
            declared = self.__post_declaration_gate(url)
            if declared:
                return self._policy_refused(declared)
        # A write gets its own single-use authorization at the transport, decided by this class's
        # write gates themselves: overriding the private _request_risk cannot open them.
        authorization: Optional[WriteAuthorization] = None
        if method not in CHECKED_METHODS:
            gate = APISentinelAuditor._write_request_risk(self, method, url)
            if gate:
                return self._policy_refused(gate)
            try:
                authorization = WriteAuthorization(method, url)
            except ValueError:
                return self._policy_refused({"safety_reason": _UNAUTHORIZED_WRITE_REASON,
                                             "safety_signal": "write_authorization"})
        previous = getattr(self._request_accounting, "write_authorization", None)
        self._request_accounting.write_authorization = authorization
        try:
            attempt = 0
            while True:
                result = self._send_http_request(method, url, data, identity_name, content_type, headers)
                if result.refusal is not None:
                    # The transport refused what this check allowed: the same policy, a later layer.
                    self._note_policy_refusal(result.refusal)
                    return result
                wait = (self._transport.rate_limit_wait(method, result, attempt)
                        if attempt < self._transport.RATE_LIMIT_RETRIES else None)
                if wait is None:
                    return result
                with self._result_lock:
                    self.stats["rate_limit_retries"] += 1
                self._transport.defer(wait)
                attempt += 1
        finally:
            self._request_accounting.write_authorization = previous

    def _policy_refused(self, risk: Mapping[str, Any]) -> HTTPResult:
        """The result of a request this auditor's own check refused; it is recorded for the check."""
        refusal = refusal_decision(risk, "auditor")
        self._note_policy_refusal(refusal)
        return HTTPResult(status=0, body="", error=refusal["safety_reason"], refusal=refusal)

    def _note_policy_refusal(self, refusal: Mapping[str, str]) -> None:
        """Remember a read-only policy refusal for the observation batch this thread is collecting.

        ``_record_result`` reads it for every record of the batch that names no
        observations: such a record cannot conclude that the target is not
        vulnerable (see ResultRecorderMixin._batch_refusals). A record that names
        its observations is decided on the ``HTTPResult.refusal`` they carry.
        """
        self._observation_batch_boundary()
        refusals = getattr(self._request_accounting, "refusals", None)
        if refusals is None:
            refusals = self._request_accounting.refusals = []
        refusals.append(dict(refusal))

    def _send_http_request(
        self, method: str, url: str, data: Optional[Any], identity_name: str,
        content_type: str, headers: Optional[Dict[str, str]],
    ) -> HTTPResult:
        self._transport.throttle()
        try:
            request_headers = headers if headers is not None else self.identity_headers(identity_name)
        except Exception as exc:
            return HTTPResult(status=0, body="", error=f"{type(exc).__name__}: {exc}")

        def record_attempt() -> None:
            self._count_transport_attempt()
            if method in READ_METHODS or method == "POST":
                self._note_operation_send(method, url)

        authorization = getattr(self._request_accounting, "write_authorization", None)
        if isinstance(authorization, WriteAuthorization) and (authorization.method, authorization.url) == (
                method, url):
            return self._transport.send(
                method, url, request_headers, data, content_type,
                on_attempt=record_attempt, on_response=self._count_request_sent,
                write_authorization=authorization,
            )
        return self._transport.send(
            method, url, request_headers, data, content_type,
            on_attempt=record_attempt, on_response=self._count_request_sent,
        )

    def _count_transport_attempt(self) -> None:
        self._request_accounting.attempts = (getattr(self._request_accounting, "attempts", None) or 0) + 1
        with self._result_lock:
            self.stats["transport_attempts"] += 1

    def _count_request_sent(self) -> None:
        with self._result_lock:
            self.stats["http_requests_sent"] += 1

    def _safe_body(self, result: HTTPResult, private_values: Iterable[str] = ()) -> Dict[str, Any]:
        if getattr(self._bopla_local, "policy", None) is not None:
            # Shared legacy observations must not persist property values or
            # enumerable response hashes, even with sensitive evidence opt-in.
            return {"status": result.status, "body": "[BOPLA RESPONSE OMITTED]",
                    "sha256": None, "truncated": result.truncated,
                    "error": "Transport failed" if result.error else None}
        secrets = (*self._secret_values, *private_values)
        if self.bopla_config:
            # A different worker may only discover a private reference later.
            # Pending bodies stay internal for comparison compatibility; every
            # public report omits them and no response digest is ever retained.
            body = "[BOPLA RESPONSE OMITTED]" if self._bopla_secret_values else sanitize_body(
                result.body, include_sensitive=False, max_chars=min(self.max_response_bytes, 4096),
                secret_values=secrets)
            body = re.sub(r"sha256=[0-9a-f]{64}", "digest omitted", body)
            return {"status": result.status, "body": body, "sha256": None,
                    "truncated": result.truncated, "error": "Transport failed" if result.error else None}
        return sanitize_record({
            "status": result.status,
            "body": sanitize_body(
                result.body,
                include_sensitive=self.include_sensitive_evidence,
                max_chars=min(self.max_response_bytes, 4096),
                secret_values=secrets,
                credential_values=self._configured_secrets,
            ),
            "sha256": evidence_body_sha256(result.body, self.include_sensitive_evidence, secrets,
                                           credential_values=self._configured_secrets),
            "truncated": result.truncated,
            "error": result.error,
        }, self.include_sensitive_evidence, secrets, credential_values=self._configured_secrets)

    def _read_observation(
        self, method: str, url: str, identity_name: str, headers: Optional[Dict[str, str]] = None,
        data: Optional[Any] = None,
    ) -> HTTPResult:
        result = self._http_request(method, url, data=data, identity_name=identity_name, headers=headers)
        observations = getattr(self._bopla_local, "observations", None)
        if observations is not None:
            observations[(url, identity_name)] = result
            # Register known values before recording any shared legacy evidence.
            try:
                document = strict_json_loads(result.body)
                values = []
                for rule in self._bopla_local.policy.get("fields", []):
                    found, value = get_path(document, rule["path"])
                    if found and ((isinstance(value, str) and value) or type(value) in (int, float)):
                        values.append(str(value))
            except (TypeError, ValueError, KeyError, RecursionError):
                # Malformed observations remain available to the evaluator's
                # conservative invalid-response decision. Redaction failures
                # themselves must not be silently swallowed.
                return result
            with self._result_lock:
                self._bopla_secret_values = self._bopla_secret_values.union(values)
                # Replace sets atomically: other workers may be iterating an
                # older snapshot while preserving the ordinary secret API.
                self._secret_values = self._secret_values.union(values)
                if values:
                    self._redact_property_history()
        return result

    def audit_endpoint_bola(self, ep: Dict[str, Any]) -> None:
        key = self._operation_key(ep)
        self._start_refusal_batch()  # direct library calls too: no earlier check's refusal reaches these records
        if ep.get("unresolved_schema_error"):
            sanitized_err = sanitize_error_message(ep["unresolved_schema_error"])
            reason = f"Schema could not be resolved safely: {sanitized_err}; no request was sent"
            if key in self.bopla_config:
                self._record_result(ep, "BOPLA", Verdict.INCONCLUSIVE, reason, {"requests_attempted": 0, "requests_sent": 0, "reason_category": "unresolved_reference"})
            self._record_result(ep, "BOLA", Verdict.INCONCLUSIVE, reason, {"requests_attempted": 0, "requests_sent": 0, "reason_category": "unresolved_reference"})
            return
        if key not in self.bopla_config:
            self._audit_endpoint_bola(ep)
            return
        policy = self.bopla_config[key]
        if validate_bopla_policy(policy):
            self._record_result(ep, "BOPLA", Verdict.INCONCLUSIVE,
                                "Invalid property policy; run offline configuration validation; no request sent",
                                {"requests_attempted": 0, "reason_category": "invalid_input"})
            return
        risk = self._operation_read_risk(ep)
        if str(ep.get("method", "")).upper() != "GET" or risk:
            self._record_result(ep, "BOPLA", Verdict.SKIPPED,
                                "Property checks require a safe GET; no request sent",
                                {"requests_attempted": 0, "reason_category": "safety_policy"})
            return
        try:
            url = self._build_url(ep, "owner")
            self_url = self._build_url(ep, "visitor")
            observation_headers = {
                identity: self._build_request_headers(ep, "owner", identity)
                for identity in ("owner", "visitor", "anonymous")
            }
        except (ParameterSerializationError, RemoteRefError) as exc:
            self._record_result(ep, "BOPLA", Verdict.INCONCLUSIVE,
                                f"Property resource parameters cannot be serialized: {exc}",
                                {"requests_attempted": 0, "reason_category": "invalid_input"})
            return
        if self._read_request_risk("GET", url) or self._read_request_risk("GET", self_url):
            self._record_result(ep, "BOPLA", Verdict.SKIPPED,
                                "Property resource GET is unsafe; no request sent",
                                {"requests_attempted": 0, "reason_category": "safety_policy"})
            return
        self._bopla_local.policy = policy
        self._bopla_local.observations = {}
        try:
            self._audit_endpoint_bola(ep)
            observations = self._bopla_local.observations
            for identity in ("owner", "visitor", "anonymous"):
                if (url, identity) not in observations:
                    self._read_observation("GET", url, identity, headers=observation_headers[identity])
            owner = observations[(url, "owner")]
            visitor_self = observations.get((self_url, "visitor")) if self_url != url else None
            # The shared batch, named as in the object check's evidence. Each property record is
            # decided on the Owner observation, its subject's observation and, for the Visitor,
            # the Visitor's own-resource baseline when present or the Anonymous control otherwise
            # (granttrace.bopla.BOPLAEvidence.evaluate).
            batch = {"owner": owner, "visitor_cross": observations[(url, "visitor")],
                     "anonymous": observations[(url, "anonymous")]}
            if visitor_self is not None:
                batch["visitor_self"] = visitor_self
            depends = {
                "visitor": ("owner", "visitor_cross", "visitor_self") if visitor_self is not None else ("owner", "visitor_cross", "anonymous"),
                "anonymous": ("owner", "anonymous"),
            }
            # An Anonymous denial the gateway can have given is no field-level evidence (shared gateway header).
            anonymous_gateway = self._anonymous_lacks_shared_gateway_header(
                observation_headers["owner"], observation_headers["anonymous"])
            # Every field rule compares the same observations; parse each once.
            assessments: Dict[int, Tuple[HTTPResult, Dict[str, Any]]] = {}
            for rule in policy["fields"]:
                for identity in ("visitor", "anonymous"):
                    decision = BOPLAEvidence.evaluate(
                        owner, observations[(url, identity)], policy=policy,
                        field=rule, identity=identity,
                        visitor_self=visitor_self,
                        assessments=assessments,
                        anonymous_without_shared_gateway_header=anonymous_gateway,
                        anonymous=observations[(url, "anonymous")],
                    )
                    evidence = {"observation_group": key + ":read", "shared_observations": True,
                                "target_url": url, "requests_attempted": len(observations),
                                "decision_evidence": decision["evidence"]}
                    finding = None
                    if decision["verdict"] == Verdict.CONFIRMED:
                        finding = {"check": "BOPLA", "type": "BOPLA (Broken Object Property Level Authorization)",
                                   "cwe": "CWE-200", "severity": "High", "endpoint": key,
                                   "target_url": url, "details": decision["reason"], "evidence": evidence}
                    self._record_result(ep, "BOPLA", decision["verdict"], decision["reason"], evidence, finding,
                                        observations=batch, depends_on=depends[identity])
        finally:
            self._bopla_local.policy = None
            self._bopla_local.observations = None

    SENSITIVE_KEY_PATTERN = re.compile(
        r"(?i)^(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|"
        r"private[_-]?key|ssn|social[_-]?security(?:[_-]?number)?|national[_-]?id|id[_-]?card|"
        r"passport(?:[_-]?(?:number|no))?|phone|mobile|phone[_-]?number|telephone|"
        r"email|email[_-]?address|date[_-]?of[_-]?birth|dob|salary|income|"
        r"credit[_-]?card(?:[_-]?number)?|bank[_-]?(?:account|card)(?:[_-]?number)?|"
        r"account[_-]?number|card[_-]?number|cvv|cvc|pin)$"
    )

    MASKED_PATTERN = re.compile(
        r"(?i)(^\*+$|^#+$|^x+$|\[?(?:redacted|masked|hidden|anonymized)\]?|\*{2,}|#{3,}|x{3,}|[•●]{2,})"
    )
    PLACEHOLDER_WORDS = frozenset({
        "none", "null", "nil", "n/a", "na", "undefined", "true", "false", "empty", "unknown", "nan"
    })
    # Responses are untrusted. Bound the heuristic walk independently of the
    # JSON parser so a deep or wide document cannot exhaust the worker.
    EXPOSURE_MAX_DEPTH = 32
    EXPOSURE_MAX_NODES = 20000
    EXPOSURE_MAX_REPORTED_PATHS = 50
    _DISPLAY_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")

    @classmethod
    def _is_sensitive_value_masked(cls, val_str: str) -> bool:
        if not val_str:
            return True
        cleaned = val_str.strip()
        if len(cleaned) < 3:
            return True
        if cleaned.lower() in cls.PLACEHOLDER_WORDS:
            return True
        return bool(cls.MASKED_PATTERN.search(cleaned))

    @classmethod
    def _extract_sensitive_values(
        cls, data: Any,
    ) -> Tuple[Dict[Tuple[Any, ...], Tuple[str, Any]], bool]:
        """Map exact JSON locations of unmasked sensitive-named scalars to (display path, value).

        The display path never repeats a response key that is not a plain
        identifier: an arbitrary key can itself be private (an e-mail used as a
        map key). ``complete`` is False when the walk stopped at a bound.
        """
        found: Dict[Tuple[Any, ...], Tuple[str, Any]] = {}
        stack: List[Tuple[Tuple[Any, ...], str, Any, int]] = [((), "", data, 0)]
        nodes = 0
        while stack:
            location, display, value, depth = stack.pop()
            nodes += 1
            if nodes > cls.EXPOSURE_MAX_NODES or depth > cls.EXPOSURE_MAX_DEPTH:
                return found, False
            if isinstance(value, dict):
                for raw_key, child in value.items():
                    key = str(raw_key)
                    shown = key if cls._DISPLAY_KEY.fullmatch(key) else "*"
                    child_location = location + (key,)
                    child_display = f"{display}.{shown}" if display else shown
                    if cls.SENSITIVE_KEY_PATTERN.match(key):
                        items = (list(enumerate(child)) if isinstance(child, list)
                                 else [(None, child)])
                        for index, item in items:
                            # Booleans are int subclasses; flags cannot identify a person.
                            if isinstance(item, bool) or not isinstance(item, (str, int, float)):
                                continue
                            if cls._is_sensitive_value_masked(str(item).strip()):
                                continue
                            if index is None:
                                found[child_location] = (child_display, item)
                            else:
                                found[child_location + (index,)] = (f"{child_display}[{index}]", item)
                    if isinstance(child, (dict, list)):
                        stack.append((child_location, child_display, child, depth + 1))
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    if isinstance(child, (dict, list)):
                        stack.append((location + (index,), f"{display}[{index}]", child, depth + 1))
        return found, True

    def _detect_sensitive_property_exposure(
        self, ep: Dict[str, Any], policy: Dict[str, Any], owner: HTTPResult, visitor: HTTPResult,
        visitor_self: Optional[HTTPResult], object_verdict: Optional[Verdict], evidence: Dict[str, Any],
        *, observations: Optional[Mapping[str, Optional[HTTPResult]]] = None,
    ) -> None:
        """Report unmasked sensitive-named Owner values returned to the Visitor (OWASP API3).

        Field names only select candidates. A match is CONFIRMED only with the
        explicit ``expected_visitor_access: deny`` policy, a CONFIRMED object-level
        decision on the same observations, and a value that differs from the
        Visitor's own record at that path. Every other match is a SUSPICIOUS
        lead; values shared with the Visitor's own record are not reported.
        ``observations`` is the shared batch the responses come from; the record
        is decided on the Owner, Visitor and Visitor own-resource observations.
        """
        batch = dict(observations) if observations is not None else {
            "owner": owner, "visitor_cross": visitor, "visitor_self": visitor_self}
        uses = ("owner", "visitor_cross", "visitor_self")
        if policy.get("expected_visitor_access") == "allow" or policy.get("expected_public") is True:
            return
        security = ep.get("security", [])
        if ep.get("security_declared", False) and (security == [] or {} in security) and not policy.get("expected_visitor_access"):
            return
        owner_assessment = AuthorizationEvidence.assess(owner)
        visitor_assessment = AuthorizationEvidence.assess(visitor)
        if not AuthorizationEvidence.valid(owner_assessment) or not AuthorizationEvidence.valid(visitor_assessment):
            return
        key = self._operation_key(ep)
        record_evidence: Dict[str, Any] = {
            "target_url": evidence.get("target_url"),
            "observation_group": key + ":read",
            "shared_observations": True,
            "requests_attempted": evidence.get("requests_attempted", 0),
            "detection_basis": "Field-name heuristic; Owner and Visitor values compared at identical JSON paths",
        }
        owner_values, owner_complete = self._extract_sensitive_values(owner_assessment["data"])
        # Register Owner values first: every later record and report redacts them.
        secrets = {str(value) for _, value in owner_values.values()}
        if secrets:
            self._publish_secret_values(secrets)
        visitor_values, visitor_complete = self._extract_sensitive_values(visitor_assessment["data"])
        if not owner_complete or not visitor_complete:
            record_evidence["reason_category"] = "insufficient_evidence"
            self._record_result(
                ep, "BOPLA_EXPOSURE", Verdict.INCONCLUSIVE,
                "A response exceeds the sensitive-property heuristic's depth or size bound; it was not fully analysed",
                record_evidence, observations=batch, depends_on=uses)
            return
        self_values: Dict[Tuple[Any, ...], Tuple[str, Any]] = {}
        self_baseline = False
        if visitor_self is not None:
            self_assessment = AuthorizationEvidence.assess(visitor_self)
            if AuthorizationEvidence.valid(self_assessment):
                self_values, self_baseline = self._extract_sensitive_values(self_assessment["data"])
        exposed: List[str] = []
        shared: List[str] = []
        for location, (path, value) in owner_values.items():
            seen = visitor_values.get(location)
            if seen is None or not json_values_equal(seen[1], value):
                continue
            own = self_values.get(location)
            # The Visitor's own record holding the same value proves nothing about the Owner.
            (shared if own is not None and json_values_equal(own[1], value) else exposed).append(path)
        if not exposed:
            return
        exposed.sort()
        missing = []
        if policy.get("expected_visitor_access") != "deny":
            missing.append("explicit_visitor_deny_policy")
        if object_verdict != Verdict.CONFIRMED:
            missing.append("confirmed_object_level_access")
        if not self_baseline:
            missing.append("visitor_self_baseline")
        reported = exposed[: self.EXPOSURE_MAX_REPORTED_PATHS]
        record_evidence.update({
            "exposed_sensitive_paths": reported,
            "exposed_sensitive_path_count": len(exposed),
            "shared_with_visitor_self_paths": sorted(shared)[: self.EXPOSURE_MAX_REPORTED_PATHS],
            "missing_evidence": missing,
        })
        listed = ", ".join(reported[:10]) + (f" and {len(exposed) - 10} more" if len(exposed) > 10 else "")
        finding = None
        if not missing:
            verdict = Verdict.CONFIRMED
            reason = ("Object-level access to the Owner resource was confirmed, and the response exposes unmasked "
                      f"sensitive-named Owner fields that differ from the Visitor's own record: {listed}")
            finding = {
                "check": "BOPLA_EXPOSURE",
                "type": "BOPLA (Excessive Sensitive Data Exposure)",
                "cwe": "CWE-200",
                "severity": "High",
                "endpoint": key,
                "target_url": evidence.get("target_url"),
                "details": reason,
                "evidence": dict(record_evidence),
            }
        else:
            verdict = Verdict.SUSPICIOUS
            reason = (f"Heuristic lead: unmasked sensitive-named Owner fields were returned to the Visitor ({listed}); "
                      "not confirmed without " + ", ".join(missing))
        self._record_result(ep, "BOPLA_EXPOSURE", verdict, reason, record_evidence, finding,
                            observations=batch, depends_on=uses)

    def _is_read_only_post(self, ep: Dict[str, Any]) -> bool:
        policy = self.bola_config.get(self._operation_key(ep), {})
        return ep.get("method") == "POST" and isinstance(policy, dict) and policy.get("read_only") is True

    @staticmethod
    def _post_bodies(policy: Dict[str, Any]) -> Optional[Tuple[Any, Any]]:
        """Return (Owner body, Visitor own-resource body) for a read-only POST.

        ``body`` is a literal payload sent unchanged by every identity.
        ``identity_bodies`` selects the Owner's object with ``owner`` (also sent
        by the Visitor's cross request and Anonymous) and, optionally, the
        Visitor's own object with ``visitor_self``. A payload is never
        reinterpreted as an identity map, so ``{"owner": "alice"}`` stays a body.
        """
        if "identity_bodies" in policy:
            bodies = policy["identity_bodies"]
            if not isinstance(bodies, dict) or bodies.get("owner") is None:
                return None
            own = bodies.get("visitor_self")
            return bodies["owner"], bodies["owner"] if own is None else own
        body = policy.get("body")
        return None if body is None else (body, body)

    @staticmethod
    def _body_selects_object(body: Any) -> bool:
        # 0 is a usable identifier; false, null and empty containers select nothing.
        if body is None or isinstance(body, bool):
            return False
        if isinstance(body, (int, float)):
            return True
        return bool(body)

    def _rbac_cell(
        self, result: HTTPResult, assessment: Dict[str, Any], *, has_role: bool, verdict: Verdict,
    ) -> Dict[str, Any]:
        """One matrix cell: the observed response and the decision, never a body."""
        if result.error:
            label = "ERROR"
        elif assessment["kind"] == ResponseDiffEngine.RESPONSE_VALID:
            label = "ALLOWED" if has_role else "UNPROVEN"
        elif assessment["kind"] == ResponseDiffEngine.RESPONSE_AUTH_DENIED:
            label = "DENIED"
        elif assessment["kind"] == ResponseDiffEngine.RESPONSE_EMPTY:
            label = "EMPTY"
        elif assessment["kind"] == ResponseDiffEngine.RESPONSE_INVALID:
            label = "UNREADABLE"
        else:
            label = f"HTTP_{result.status}"
        return {
            "status": result.status,
            "response": label,
            "access": "VIOLATION" if verdict == Verdict.CONFIRMED else label,
            "verdict": verdict.value,
            "violation": verdict == Verdict.CONFIRMED,
        }

    def _execute_rbac_matrix_checks(
        self, ep: Dict[str, Any], policy: Dict[str, Any], url: str, body: Any, anonymous: HTTPResult,
        *, shared: Optional[Mapping[str, Optional[HTTPResult]]] = None,
    ) -> None:
        """Probe ``identities.roles`` against the same request and decide each role like BFLA.

        A lower role is CONFIRMED only when a valid privileged-role baseline,
        a clean Anonymous denial and configured ``private_data_paths`` values
        from that baseline in the role's valid response all agree. A 200 with
        data but no such evidence is UNPROVEN in the matrix and INCONCLUSIVE
        as a result. Nothing is sent without an explicit ``required_role``.
        Each record is decided on its own role probes and the Anonymous
        observation of the shared batch (``shared``), never on another role's.
        """
        batch: Dict[str, Optional[HTTPResult]] = dict(shared) if shared is not None else {"anonymous": anonymous}
        roles = self.identities.get("roles")
        required_role = policy.get("required_role")
        if not isinstance(roles, dict) or not roles or not isinstance(required_role, str) or not required_role.strip():
            return
        key = self._operation_key(ep)
        method = str(ep["method"]).upper()
        if any(not isinstance(name, str) or name.lower() in {"owner", "visitor", "anonymous", "roles"}
               for name in roles):
            # Built-in identities resolve first, so such a role would borrow their credentials.
            self._record_result(
                ep, "RBAC", Verdict.INCONCLUSIVE,
                "identities.roles contains a role named like a built-in identity; run offline configuration "
                "validation; no RBAC probe was sent",
                {"requests_attempted": 0, "requests_sent": 0, "reason_category": "invalid_input",
                 "required_role": required_role}, observations=batch, depends_on=())
            return
        entry: Dict[str, Any] = {"endpoint": key, "method": method, "required_role": required_role, "roles": {}}

        def role_of(name: str, data: Dict[str, Any]) -> str:
            role = data.get("role")
            return role if isinstance(role, str) and role.strip() else name

        def store() -> None:
            with self._result_lock:
                self.rbac_matrix[key] = entry

        privileged = next(((name, data) for name, data in roles.items()
                           if isinstance(data, dict) and role_of(name, data) == required_role), None)
        if privileged is None:
            self._record_result(
                ep, "RBAC", Verdict.INCONCLUSIVE,
                f"No configured role in identities.roles has required_role '{required_role}'; no RBAC probe was sent",
                {"requests_attempted": 0, "requests_sent": 0, "reason_category": "missing_baseline",
                 "required_role": required_role}, observations=batch, depends_on=())
            return

        def probe(name: str, data: Dict[str, Any]) -> Tuple[Optional[HTTPResult], Optional[str]]:
            try:
                headers = self._build_request_headers(ep, "owner", name)
            except (ParameterSerializationError, RemoteRefError, KeyError, ValueError) as exc:
                return None, sanitize_error_message(str(exc))
            data_body = None
            if method == "POST":
                data_body = data["body"] if data.get("body") is not None else body
            return self._http_request(method, url, data=data_body, identity_name=name, headers=headers), None

        privileged_name, privileged_data = privileged
        baseline, error = probe(privileged_name, privileged_data)
        baseline_assessment = AuthorizationEvidence.assess(baseline) if baseline is not None else None
        if baseline is None or baseline_assessment is None or not AuthorizationEvidence.valid(baseline_assessment):
            entry["roles"][privileged_name] = (
                {"status": None, "response": "ERROR", "access": "ERROR", "verdict": Verdict.INCONCLUSIVE.value,
                 "violation": False} if baseline is None or baseline_assessment is None else
                dict(self._rbac_cell(baseline, baseline_assessment, has_role=True, verdict=Verdict.INCONCLUSIVE)))
            entry["roles"][privileged_name].update({"role": required_role, "baseline": True})
            store()
            reason = (f"Privileged role '{privileged_name}' could not establish a valid baseline"
                      + (f": {error}" if error else f" (HTTP {baseline.status})" if baseline is not None else "")
                      + "; lower roles were not probed")
            self._record_result(ep, "RBAC", Verdict.INCONCLUSIVE, reason, {
                "target_url": url, "rbac_role": privileged_name, "role": required_role,
                "required_role": required_role, "reason_category": "missing_baseline",
            }, observations={**batch, "privileged_role": baseline}, depends_on=("privileged_role",))
            return
        entry["roles"][privileged_name] = dict(
            self._rbac_cell(baseline, baseline_assessment, has_role=True, verdict=Verdict.AUTHORIZED),
            role=required_role, baseline=True)
        private_paths = policy.get("private_data_paths", [])
        for role_name, role_data in roles.items():
            if role_name == privileged_name or not isinstance(role_data, dict):
                continue
            role = role_of(role_name, role_data)
            result, error = probe(role_name, role_data)
            record: Dict[str, Any] = {
                "target_url": url, "rbac_role": role_name, "role": role, "required_role": required_role,
                "privileged_role": privileged_name,
            }
            probes = {**batch, "privileged_role": baseline, "role": result}
            if result is None or result.error:
                entry["roles"][role_name] = {"status": None if result is None else result.status, "role": role,
                                             "response": "ERROR", "access": "ERROR",
                                             "verdict": Verdict.ERROR.value, "violation": False}
                failure = error or sanitize_error_message(result.error if result is not None and result.error else "") \
                    or "transport error"
                self._record_result(ep, "RBAC", Verdict.ERROR,
                                    f"RBAC probe for role '{role_name}' failed: {failure}", record,
                                    observations=probes, depends_on=("privileged_role", "role"))
                continue
            decision = AuthorizationEvidence.evaluate_bfla(
                baseline, result, anonymous,
                role_policy={"required_role": required_role, "owner_role": required_role, "visitor_role": role,
                             "expected_public": policy.get("expected_public"),
                             "not_found_is_denial": policy.get("not_found_is_denial") is True},
                private_data_paths=private_paths,
            )
            verdict = decision["verdict"]
            assessment = AuthorizationEvidence.assess(result)
            if policy.get("not_found_is_denial") is True:
                assessment = ResponseDiffEngine.not_found_as_denial(assessment, result.body, baseline_assessment)
            entry["roles"][role_name] = dict(
                self._rbac_cell(result, assessment, has_role=role == required_role, verdict=verdict), role=role)
            record.update({"status": result.status, "decision_evidence": decision["evidence"]})
            reason = f"Role '{role_name}' ({role}): {decision['reason']}"
            finding = None
            if verdict == Verdict.CONFIRMED:
                finding = {
                    "check": "RBAC",
                    "type": "BFLA (RBAC Matrix Privilege Violation)",
                    "cwe": "CWE-285",
                    "severity": "High",
                    "endpoint": key,
                    "target_url": url,
                    "details": reason,
                    "evidence": dict(record),
                }
            # evaluate_bfla compares this role with the baseline and the shared Anonymous observation.
            self._record_result(ep, "RBAC", verdict, reason, record, finding,
                                observations=probes, depends_on=("privileged_role", "role", "anonymous"))
        store()

    def rbac_matrix_record(self) -> Dict[str, Any]:
        """Return a sanitized copy of rbac_matrix for reporting."""
        with self._result_lock:
            matrix = copy.deepcopy(self.rbac_matrix)
        records = (self._safe_operation_record(key, record) for key, record in matrix.items())
        return {record["endpoint"]: record for record in records}

    def _safe_operation_record(self, key: str, record: Dict[str, Any]) -> Dict[str, Any]:
        """The record of one operation in the plan or the role matrix without sensitive values.

        Each operation is sanitized on its own: the size limits of the evidence boundary are meant for one
        record, and would cut off the operations of a large specification.
        """
        safe = sanitize_record(record, self.include_sensitive_evidence, self._secret_values,
                               credential_values=self._configured_secrets)
        safe["endpoint"] = sanitize_operation_key(key, self._configured_secrets)
        return safe

    def _audit_endpoint_bola(self, ep: Dict[str, Any]) -> None:
        method = str(ep.get("method", "")).upper()
        if method not in ("GET", "POST"):
            self._record_result(ep, "BOLA", Verdict.SKIPPED,
                                "BOLA read-only checks support GET and read-only POST; no method substitution or request was made",
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0,
                                          "requests_sent": 0, "safety_signal": "method"})
            return
        policy = self.bola_config.get(self._operation_key(ep), {})
        owner_body: Any = None
        self_body: Any = None
        if method == "POST":
            if policy.get("read_only") is not True:
                self._record_result(ep, "BOLA", Verdict.SKIPPED,
                                    "POST operations require explicit 'read_only: true' policy for BOLA auditing; state-changing requests are blocked",
                                    evidence={"reason_category": "safety_policy", "requests_attempted": 0,
                                              "requests_sent": 0, "safety_signal": "method"})
                return
            bodies = self._post_bodies(policy)
            if bodies is None:
                self._record_result(ep, "BOLA", Verdict.INCONCLUSIVE,
                                    "Read-only POST operation requires a 'body' or 'identity_bodies.owner' policy; no request was sent",
                                    evidence={"reason_category": "invalid_input", "requests_attempted": 0,
                                              "requests_sent": 0})
                return
            owner_body, self_body = bodies
        # For POST this also requires a named read action and refuses the wider
        # POST mutation vocabulary; the read_only declaration alone is not enough.
        risk = self._operation_read_risk(ep)
        if risk:
            self._record_result(ep, "BOLA", Verdict.SKIPPED, risk["safety_reason"],
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0,
                                          "requests_sent": 0, **risk})
            return
        validation = ConfigValidator.validate({"bola": {self._operation_key(ep): policy}})
        if not validation.is_valid:
            self._record_result(ep, "BOLA", Verdict.INCONCLUSIVE,
                                "BOLA operation policy is invalid; run offline configuration validation; no request was sent",
                                evidence={"reason_category": "invalid_input", "requests_attempted": 0})
            return
        has_selector = self._has_object_selector(ep) or (method == "POST" and self._body_selects_object(owner_body))
        if not has_selector or ("{" not in ep["path"] and policy.get("private_data_paths")):
            self._audit_collection(ep, policy, owner_body)
            return
        expected_access = policy.get("expected_visitor_access", "deny")
        try:
            owner_url = self._build_url(ep, "owner")
            visitor_self_url = self._build_url(ep, "visitor")
            owner_headers = self._build_request_headers(ep, "owner", "owner")
            visitor_cross_headers = self._build_request_headers(ep, "owner", "visitor")
            anonymous_headers = self._build_request_headers(ep, "owner", "anonymous")
            visitor_self_headers = self._build_request_headers(ep, "visitor", "visitor")
        except (ParameterSerializationError, RemoteRefError) as exc:
            self._record_result(ep, "BOLA", Verdict.INCONCLUSIVE, str(exc),
                                evidence={"reason_category": "invalid_input", "requests_attempted": 0})
            return
        risk = self._request_risk(method, owner_url) or self._request_risk(method, visitor_self_url)
        if risk:
            self._record_result(ep, "BOLA", Verdict.SKIPPED, risk["safety_reason"],
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0,
                                          "requests_sent": 0, **risk})
            return
        # The cross-identity and Anonymous requests repeat the Owner request
        # exactly (URL and, for POST, body); only the credentials change. GET
        # never carries a body.
        owner = self._read_observation(method, owner_url, identity_name="owner", headers=owner_headers, data=owner_body)
        visitor_cross = self._read_observation(method, owner_url, identity_name="visitor", headers=visitor_cross_headers, data=owner_body)
        anonymous = self._read_observation(method, owner_url, identity_name="anonymous", headers=anonymous_headers, data=owner_body)
        visitor_self = None
        if (visitor_self_url != owner_url or visitor_self_headers != visitor_cross_headers
                or not json_values_equal(self_body, owner_body)):
            visitor_self = self._read_observation(
                method, visitor_self_url, identity_name="visitor", headers=visitor_self_headers, data=self_body
            )

        request_results = {
            "owner": owner,
            "visitor_cross": visitor_cross,
            "anonymous": anonymous,
        }
        if visitor_self is not None:
            request_results["visitor_self"] = visitor_self
        transport_errors = [f"{name}: {item.error}" for name, item in request_results.items() if item.error]
        private_values = self._private_evidence_values(owner, policy)
        evidence: Dict[str, Any] = {
            "requests_attempted": len(request_results),
            "target_url": owner_url,
            "visitor_self_url": visitor_self_url if visitor_self is not None else None,
            **{name: self._safe_body(item, private_values) for name, item in request_results.items()},
        }
        if method == "POST":
            # Bodies are operator selectors; record that they were used, not their values.
            evidence["request_method"] = "POST"
            evidence["request_body"] = "configured; values omitted"
        if any(item.truncated for item in request_results.values()):
            self._record_result(ep, "BOLA", Verdict.INCONCLUSIVE,
                                "A response was truncated; authorization comparison is incomplete", evidence=evidence,
                                observations=request_results)
            return
        if transport_errors:
            reason = "A property observation failed transport" if self.bopla_config else "; ".join(transport_errors)
            self._record_result(ep, "BOLA", Verdict.ERROR, reason, evidence=evidence, observations=request_results)
            return

        security = ep.get("security", [])
        requires_auth = bool(security) and {} not in security
        expected_public = policy.get("expected_public") is True or (
            ep.get("security_declared", False) and security == []
        )
        evaluation = ResponseDiffEngine.evaluate_bola(
            owner.as_tuple(),
            visitor_cross.as_tuple(),
            anonymous.as_tuple(),
            visitor_self=visitor_self.as_tuple() if visitor_self is not None else None,
            expected_public=expected_public,
            requires_auth=requires_auth,
            resource_id_paths=policy.get("resource_id_paths"),
            not_found_is_denial=policy.get("not_found_is_denial") is True,
        )

        verdict = self._map_bola_verdict(evaluation.get("verdict", "INCONCLUSIVE"))
        reason = evaluation.get("reason", "No reason supplied")
        # OpenAPI cannot establish business authorization. Apply ONLY the explicit
        # expectation for this selected identity/resource pair after the existing
        # data, self-baseline and anonymous-denial evidence checks have succeeded.
        if expected_access == "allow" and verdict == Verdict.CONFIRMED:
            verdict = Verdict.AUTHORIZED
            reason = "Configured Visitor is authorized to read this selected Owner resource; observed access matches this pair's explicit policy"
        elif expected_access == "allow" and verdict == Verdict.SECURE:
            verdict = Verdict.INCONCLUSIVE
            reason = "Configured Visitor should have access to this selected Owner resource, but was denied; verify the identity and sharing/admin policy"
        evidence["metrics"] = {
            key: value
            for key, value in evaluation.items()
            if key not in {"verdict", "reason"} and isinstance(value, (str, int, float, bool, type(None)))
        }
        evidence["decision_evidence"] = evaluation.get("evidence", {})
        evidence["decision_evidence"]["expected_visitor_access"] = expected_access
        evidence["decision_evidence"]["policy_scope"] = "Configured Owner/Visitor identities and selected resource pair only"
        if owner.status == 404:
            evidence["reason_category"] = "missing_resource_id"
        finding = None
        if verdict == Verdict.CONFIRMED:
            finding = {
                "type": "BOLA (Broken Object Level Authorization)",
                "cwe": "CWE-639",
                "severity": "High",
                "endpoint": self._operation_key(ep),
                "target_url": owner_url,
                "details": evaluation.get("reason", "Cross-identity access was confirmed"),
                "evidence": evidence,
            }
            with self._result_lock:
                self.stats["bola_confirmed"] += 1
        # One batch of observations, several records: each record names the batch and is decided on
        # the observations its own decision uses (ResultRecorderMixin._batch_refusals).
        self._record_result(
            ep,
            "BOLA",
            verdict,
            reason,
            evidence=evidence,
            finding=finding,
            observations=request_results,
        )
        # Legacy object checks retain their evidence model and result count.
        # Extra detection items are selected by explicit new policy; incidental
        # anonymous access and admin words remain leads in the existing evidence.
        if policy.get("private_data_paths") or policy.get("required_role"):
            self._record_expanded_read_checks(
                ep, policy, owner, visitor_cross, anonymous, evidence, visitor_self=visitor_self,
                anonymous_without_shared_gateway_header=self._anonymous_lacks_shared_gateway_header(
                    owner_headers, anonymous_headers))
        if policy.get("detect_sensitive_exposure") is True:
            self._detect_sensitive_property_exposure(ep, policy, owner, visitor_cross, visitor_self, verdict, evidence,
                                                     observations=request_results)
        # Role probes run last so their requests are counted in their own results.
        self._execute_rbac_matrix_checks(ep, policy, owner_url, owner_body, anonymous, shared=request_results)

    @staticmethod
    def _is_admin_endpoint(ep: Dict[str, Any]) -> bool:
        tokens = {"admin", "administrator", "system", "management", "internal", "privileged"}
        path = set(str(ep.get("path", "")).lower().strip("/").split("/"))
        metadata = " ".join(str(ep.get(key, "")) for key in ("tags", "operation_id", "summary")).lower()
        return bool(path.intersection(tokens)) or any(token in metadata for token in tokens)

    def _record_expanded_read_checks(
        self, ep: Dict[str, Any], policy: Dict[str, Any], owner: HTTPResult,
        visitor: HTTPResult, anonymous: HTTPResult, evidence: Dict[str, Any], *, collection: bool = False,
        visitor_self: Optional[HTTPResult] = None, anonymous_without_shared_gateway_header: bool = False,
    ) -> None:
        """Record BOLA (collection), BROKEN_AUTH and BFLA from one batch of observations.

        Each record is decided on the observations its evaluator reads, so a
        policy refusal of one identity's request stays with every record that
        depends on it, and only with those (ResultRecorderMixin._batch_refusals).
        ``anonymous_without_shared_gateway_header`` (RequestBuilderMixin.
        _anonymous_lacks_shared_gateway_header) keeps BROKEN_AUTH from concluding SECURE on an
        Anonymous denial the gateway can have given.
        """
        batch: Dict[str, Optional[HTTPResult]] = {"owner": owner, "visitor_cross": visitor, "anonymous": anonymous}
        if visitor_self is not None:
            batch["visitor_self"] = visitor_self
        # A valid Visitor own-resource baseline in this batch shows the server accepted the Visitor's credential;
        # without it a Visitor denial with 401, or one identical to Anonymous's, concludes nothing.
        visitor_accepted = visitor_self is not None and AuthorizationEvidence.valid(AuthorizationEvidence.assess(visitor_self))
        uses = {"BOLA": ("owner", "visitor_cross", "anonymous"), "BROKEN_AUTH": ("owner", "anonymous"),
                "BFLA": ("owner", "visitor_cross", "anonymous")}
        security = ep.get("security", [])
        requires_auth = bool(security) and {} not in security
        expected_public = policy.get("expected_public") is True or (
            ep.get("security_declared", False) and (security == [] or {} in security))
        private_paths = policy.get("private_data_paths", [])
        decisions = []
        if collection:
            collection_policy = dict(policy, expected_public=expected_public)
            decisions.append(("BOLA", "CWE-639", AuthorizationEvidence.evaluate_collection(
                owner, visitor, anonymous, policy=collection_policy, requires_auth=requires_auth,
                credential_accepted=visitor_accepted)))
        if requires_auth or private_paths:
            decisions.append(("BROKEN_AUTH", "CWE-306", AuthorizationEvidence.evaluate_auth(
                owner, anonymous, requires_auth=requires_auth, expected_public=expected_public,
                private_data_paths=private_paths, not_found_is_denial=policy.get("not_found_is_denial") is True,
                anonymous_without_shared_gateway_header=anonymous_without_shared_gateway_header)))
        candidate = self._is_admin_endpoint(ep)
        if candidate or policy.get("required_role"):
            decisions.append(("BFLA", "CWE-285", AuthorizationEvidence.evaluate_bfla(
                owner, visitor, anonymous, role_policy=dict(policy, expected_public=expected_public), private_data_paths=private_paths,
                candidate=candidate, credential_accepted=visitor_accepted)))
        # All results describe the same observations, not additional HTTP traffic.
        group_id = self._operation_key(ep) + ":read"
        for check, cwe, decision in decisions:
            decision_evidence = dict(evidence)
            decision_evidence.update({"observation_group": group_id, "shared_observations": True,
                                      "decision_evidence": decision["evidence"]})
            verdict = decision["verdict"]
            finding = None
            if verdict == Verdict.CONFIRMED:
                finding = {"type": {"BOLA": "BOLA (Collection Private Data Exposure)",
                                    "BROKEN_AUTH": "Broken Authentication (Private Data Exposure)",
                                    "BFLA": "Broken Function Level Authorization"}[check],
                           "cwe": cwe, "severity": "High", "endpoint": self._operation_key(ep),
                           "target_url": evidence.get("target_url"), "details": decision["reason"],
                           "evidence": decision_evidence}
                if check == "BOLA":
                    with self._result_lock:
                        self.stats["bola_confirmed"] += 1
            self._record_result(ep, check, verdict, decision["reason"], decision_evidence, finding,
                                observations=batch, depends_on=uses[check])

    def _audit_collection(self, ep: Dict[str, Any], policy: Dict[str, Any], body: Any = None) -> None:
        security = ep.get("security", [])
        if not (bool(security) and {} not in security or self._is_admin_endpoint(ep)
                or policy.get("private_data_paths") or policy.get("required_role")):
            self._record_result(ep, "BOLA", Verdict.SKIPPED,
                                "No object selector or selected collection evidence policy was found",
                                evidence={"reason_category": "not_applicable", "requests_attempted": 0})
            return
        collection_selected = not ("resource_id_paths" in policy and "private_data_paths" not in policy)
        if not collection_selected:
            # An existing resource-identifier policy selects the object detector;
            # it does not declare Owner-private collection values. Preserve that
            # detector's not-applicable result when there is no object selector.
            # Authentication/function probes are separate selected checks; they
            # cannot turn missing collection comparison evidence into isolation.
            self._record_result(ep, "BOLA", Verdict.SKIPPED,
                                "Object identifier policy has no object selector; no private-data collection policy was supplied",
                                evidence={"reason_category": "not_applicable", "requests_attempted": 0})
        try:
            url = self._build_url(ep, "owner")
            owner_headers = self._build_request_headers(ep, "owner", "owner")
            visitor_headers = self._build_request_headers(ep, "owner", "visitor")
            anonymous_headers = self._build_request_headers(ep, "owner", "anonymous")
        except (ParameterSerializationError, RemoteRefError) as exc:
            self._record_result(ep, "BOLA", Verdict.INCONCLUSIVE, str(exc),
                                evidence={"reason_category": "invalid_input", "requests_attempted": 0})
            return
        req_method = str(ep.get("method", "GET")).upper()
        # Every identity repeats the Owner's request; a GET never carries a body.
        data = body if req_method == "POST" else None
        risk = self._request_risk(req_method, url)
        if risk:
            self._record_result(ep, "BOLA", Verdict.SKIPPED, risk["safety_reason"],
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0, **risk})
            return
        owner = self._read_observation(req_method, url, identity_name="owner", headers=owner_headers, data=data)
        visitor = self._read_observation(req_method, url, identity_name="visitor", headers=visitor_headers, data=data)
        anonymous = self._read_observation(req_method, url, identity_name="anonymous", headers=anonymous_headers, data=data)
        # Capture once before recording resets this worker's accounting.
        attempts = getattr(self._request_accounting, "attempts", None)
        private_values = self._private_evidence_values(owner, policy)
        evidence = {"target_url": url, "requests_attempted": 3 if attempts is None else attempts,
                    "owner": self._safe_body(owner, private_values), "visitor_cross": self._safe_body(visitor, private_values),
                    "anonymous": self._safe_body(anonymous, private_values)}
        if req_method == "POST":
            evidence["request_method"] = "POST"
            evidence["request_body"] = "configured; values omitted"
        self._record_expanded_read_checks(
            ep, policy, owner, visitor, anonymous, evidence, collection=collection_selected,
            anonymous_without_shared_gateway_header=self._anonymous_lacks_shared_gateway_header(
                owner_headers, anonymous_headers))
        batch = {"owner": owner, "visitor_cross": visitor, "anonymous": anonymous}
        if policy.get("detect_sensitive_exposure") is True:
            # A collection has no Visitor own-resource baseline or object-level
            # decision, so any sensitive-field match here remains a lead.
            self._detect_sensitive_property_exposure(ep, policy, owner, visitor, None, None, evidence,
                                                     observations=batch)
        self._execute_rbac_matrix_checks(ep, policy, url, data, anonymous, shared=batch)

    @staticmethod
    def _has_object_selector(ep: Dict[str, Any]) -> bool:
        return "{" in ep["path"] or any(item.get("in") == "query" for item in ep.get("parameters", []))

    def _authoritative_patch_state(
        self, ep: Dict[str, Any], mutation_url: str, readback: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """No generic HTTP observation can establish authoritative resource state.

        The bundled in-process Demo overrides this with direct database access.
        This is an internal integration seam, never a configuration assertion or
        a cache-header heuristic. External CLI targets have no implementation.
        """
        return None

    def _has_patch_state_authority(self) -> bool:
        implementation = getattr(self._authoritative_patch_state, "__func__", None)
        return implementation is not APISentinelAuditor._authoritative_patch_state

    def _verified_patch_document(
        self, result: HTTPResult, ep: Dict[str, Any], mutation_url: str, readback: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        document = self._json_object(result)
        if document is None:
            return None
        try:
            authority = self._authoritative_patch_state(ep, mutation_url, readback)
        except Exception:
            return None
        # Exact complete-document equality is required before ignoring volatile
        # paths for restoration comparison. Matching HTTP content alone is not proof.
        if not isinstance(authority, dict) or not json_values_equal(document, authority):
            return None
        return document

    @staticmethod
    def _json_object(result: HTTPResult) -> Optional[Dict[str, Any]]:
        # HTTP shape checks only; callers must separately verify state authority.
        # Generic 2xx includes pending, transformed and partial representations;
        # those cannot certify snapshots, persistence or restoration.
        if result.error is not None or result.status != 200 or result.truncated:
            return None
        headers = {name.lower(): value for name, value in result.headers.items()}
        if "content-range" in headers:
            return None
        # Explicitly aged/stale representations cannot support a state claim,
        # even when a gateway gives them HTTP 200. Absence of these headers is
        # not proof of freshness; active transactions separately require authority.
        if "age" in headers:
            try:
                if int(headers["age"]) != 0:
                    return None
            except ValueError:
                return None
        if re.search(r"(?:^|,)\s*11[01]\s", headers.get("warning", "")):
            return None
        try:
            value = strict_json_loads(result.body)
        except (ValueError, RecursionError):
            return None
        if not isinstance(value, dict) or not value:
            return None
        assessment = ResponseDiffEngine.classify_response(result.status, result.body)
        return value if assessment.get("kind") == ResponseDiffEngine.RESPONSE_VALID else None

    def _normalise_mutation_cases(self, schema: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        cases: List[Dict[str, Any]] = []
        builder = getattr(SmartDataGenerator, "build_mass_assignment_cases", None)
        if callable(builder):
            generated = builder(schema)
            for item in generated or []:
                if not isinstance(item, dict):
                    continue
                if "field_path" in item and "value" in item:
                    cases.append(
                        {
                            "field_path": str(item["field_path"]),
                            "path": item.get("path", item["field_path"]),
                            "value": item["value"],
                            "payload": copy.deepcopy(item.get("payload"))
                            if isinstance(item.get("payload"), dict)
                            else {},
                        }
                    )
                    continue
                if "path" in item and "value" in item:
                    cases.append({
                        "field_path": str(item["path"]),
                        "path": item["path"],
                        "value": item["value"],
                        "payload": copy.deepcopy(item.get("payload"))
                        if isinstance(item.get("payload"), dict)
                        else {},
                    })
                    continue
                configured_payload = item.get("payload")
                payload = configured_payload if isinstance(configured_payload, dict) else item
                for field_path, value in payload.items():
                    cases.append({
                        "field_path": str(field_path),
                        "path": field_path,
                        "value": value,
                        "payload": copy.deepcopy(payload),
                    })
        if not cases:
            payload = SmartDataGenerator.build_mass_assignment_payload(schema)
            cases = [
                {
                    "field_path": str(key),
                    "path": key,
                    "value": value,
                    "payload": {key: copy.deepcopy(value)},
                }
                for key, value in payload.items()
            ]

        unique: Dict[str, Dict[str, Any]] = {}
        for case in cases:
            unique.setdefault(case["field_path"], case)
        return list(unique.values())

    def _readback_for(self, ep: Dict[str, Any], all_endpoints: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        configured = self.readback_config.get(self._operation_key(ep))
        if isinstance(configured, dict):
            return configured
        return None

    def _readback_endpoint(
        self,
        ep: Dict[str, Any],
        mapping: Dict[str, Any],
    ) -> Dict[str, Any]:
        # Renaming a path placeholder does not change the executed operation.
        # Keep declared semantic metadata even for an equivalent configured
        # template, so an unsafe readback is rejected during planning.
        mapping_shape = re.sub(r"\{[^}]+\}", "{}", str(mapping["path"]))
        documented = self._read_safety_snapshot().readbacks.get(
            (str(mapping.get("method", "GET")).upper(), mapping_shape)
        )
        # Semantic equivalence does not rename parameter metadata. Preserve the
        # historical fallback unless the declared template matches exactly.
        parameter_source = documented if documented and documented["path"] == str(mapping["path"]) else ep
        return {
            "method": str(mapping.get("method", "GET")).upper(),
            "path": str(mapping["path"]),
            "parameters": mapping["parameters"] if "parameters" in mapping else copy.deepcopy(parameter_source.get("parameters", [])),
            "spec_version": (documented or ep).get("spec_version", self.parser.raw_spec.get("openapi", self.parser.raw_spec.get("swagger", ""))),
            "operation_id": (documented or {}).get("operation_id", ""),
            "summary": (documented or {}).get("summary", ""),
            "description": (documented or {}).get("description", ""),
        }

    def _readback_result(
        self,
        ep: Dict[str, Any],
        mapping: Dict[str, Any],
        identity_name: str,
    ) -> Tuple[str, HTTPResult]:
        read_ep = self._readback_endpoint(ep, mapping)
        if read_ep["method"] != "GET":
            raise ParameterSerializationError("Readback must use GET; no method substitution or request was made")
        risk = self._operation_read_risk(read_ep)
        if risk:
            raise ParameterSerializationError(risk["safety_reason"])
        url = self._build_url(read_ep, identity_name, mapping.get("parameter_values"))
        risk = self._read_request_risk("GET", url)
        if risk:
            raise ParameterSerializationError(risk["safety_reason"])
        headers = self._build_request_headers(read_ep, identity_name, identity_name, mapping.get("parameter_values"))
        return url, self._http_request(read_ep["method"], url, identity_name=identity_name, headers=headers)

    def _resource_lock(self, key: str) -> threading.Lock:
        with self._resource_locks_guard:
            return self._resource_locks.setdefault(key, threading.Lock())

    @staticmethod
    def _poll_settings(readback: Dict[str, Any]) -> Tuple[int, float]:
        try:
            attempts = min(10, max(1, int(readback.get("readback_attempts", 3))))
            delay = min(5.0, max(0.0, float(readback.get("readback_delay", 0.1))))
            return attempts, delay
        except (TypeError, ValueError, OverflowError):
            return 3, 0.1

    def _write_request(self, ep: Dict[str, Any], url: str, payload: Dict[str, Any]) -> HTTPResult:
        content_type = str(ep.get("request_content_type") or "application/json")
        if content_type.lower() == "application/json":
            return self._http_request(ep["method"], url, data=payload, identity_name="visitor")
        return self._http_request(ep["method"], url, data=payload, identity_name="visitor",
                                  content_type=content_type)

    def _rollback_and_verify(
        self, ep: Dict[str, Any], mutation_url: str,
        readback: Dict[str, Any], snapshot: PatchSnapshot,
    ) -> Tuple[bool, HTTPResult, HTTPResult]:
        """Restore every written container and verify the entire snapshot, not just the probe."""
        try:
            rollback_http = self._write_request(ep, mutation_url, snapshot.restore)
        except Exception as exc:
            rollback_http = HTTPResult(0, "", error=f"{type(exc).__name__}: {exc}")
        attempts, delay = self._poll_settings(readback)
        restored_http = HTTPResult(0, "", error="rollback readback was not attempted")
        verified = False
        for attempt in range(attempts):
            try:
                _, restored_http = self._readback_result(ep, readback, "visitor")
                verified = snapshot.matches(self._verified_patch_document(
                    restored_http, ep, mutation_url, readback))
            except Exception as exc:
                restored_http = HTTPResult(0, "", error=f"{type(exc).__name__}: {exc}")
            # A response that cannot be decoded, or async restoration, is not a safe success.
            if verified and rollback_http.ok and rollback_http.status != 202:
                return True, rollback_http, restored_http
            if attempt + 1 < attempts:
                time.sleep(delay)
        return False, rollback_http, restored_http

    def _execute_patch_case(
        self, ep: Dict[str, Any], mutation_url: str, readback: Dict[str, Any],
        snapshot: PatchSnapshot,
    ) -> Dict[str, Any]:
        """Every possibly-sent mutation passes through finally-based recovery."""
        mutation = HTTPResult(0, "", error="mutation was not completed")
        after_http = HTTPResult(0, "", error="read-after-write was not completed")
        after = None
        recovery_needed = True
        rollback_ok = False
        rollback_http = HTTPResult(0, "", error="not attempted")
        restored_http = HTTPResult(0, "", error="not attempted")
        failure = None
        try:
            mutation = self._write_request(ep, mutation_url, snapshot.mutation)
            attempts, delay = self._poll_settings(readback)
            for attempt in range(attempts):
                _, after_http = self._readback_result(ep, readback, "visitor")
                after = self._verified_patch_document(after_http, ep, mutation_url, readback)
                if after is not None and not snapshot.covers_document(after):
                    after = None
                if (after is not None and not snapshot.matches(after)) or attempt + 1 == attempts:
                    break
                time.sleep(delay)
            # Only an independently checked complete state allows skipping a
            # redundant restore; a configured consistency label is not proof.
            recovery_needed = not (
                readback.get("consistency") == "strong"
                and snapshot.matches(after)
                and not mutation.error
                and mutation.status != 202
                and (mutation.ok or mutation.status in self.AUTH_DENIAL_STATUSES)
            )
            if not recovery_needed:
                rollback_ok = True
                restored_http = after_http
        except Exception as exc:
            failure = f"{type(exc).__name__}: {exc}"
        finally:
            # Fail closed BEFORE invoking recovery: recovery code can itself fail.
            previous_halt = self._writes_halted_reason
            self._writes_halted_reason = (
                "Recovery could not be guaranteed; later write tests stopped. "
                "Inspect the dedicated test resource before retrying."
            )
            try:
                if recovery_needed:
                    rollback_ok, rollback_http, restored_http = self._rollback_and_verify(
                        ep, mutation_url, readback, snapshot
                    )
            except Exception as exc:
                rollback_ok = False
                failure = f"Recovery raised {type(exc).__name__}: {exc}"
                rollback_http = HTTPResult(0, "", error=failure)
            if rollback_ok and mutation.status != 202 and rollback_http.status != 202:
                self._writes_halted_reason = previous_halt
        return {
            "mutation": mutation, "after_http": after_http, "after": after,
            "rollback": rollback_http, "restored": restored_http,
            "rollback_verified": rollback_ok, "recovery_sent": recovery_needed,
            "failure": failure,
        }

    def audit_endpoint_mass_assignment(
        self, ep: Dict[str, Any], all_endpoints: List[Dict[str, Any]]
    ) -> None:
        # Keep the halt check and entire transaction under one gate, including
        # direct library calls. A waiting caller must observe an earlier failure.
        with self._write_lock:
            self._audit_endpoint_mass_assignment(ep, all_endpoints)

    def _audit_endpoint_mass_assignment(
        self, ep: Dict[str, Any], all_endpoints: List[Dict[str, Any]]
    ) -> None:
        # Runs under the write lock. No refusal of an earlier check reaches these records. The
        # public entry point above stays byte-identical: scripts/verify_pr43_integration.py pins it.
        self._start_refusal_batch()
        plan = self._mass_assignment_preflight(ep, all_endpoints)
        if plan is None:
            return
        with self._resource_lock(plan["mutation_url"]):
            for case in plan["cases"]:
                if self._mass_assignment_case(ep, plan, case):
                    return
        self._record_mass_assignment_summary(ep, plan)

    def _mass_assignment_preflight(
        self, ep: Dict[str, Any], all_endpoints: List[Dict[str, Any]]
    ) -> Optional[Dict[str, Any]]:
        """Run every check that precedes a write.

        Returns None after recording why no write may be sent; otherwise the
        prepared cases, the shared result lists and the values the cases need.
        """
        if ep.get("unresolved_schema_error"):
            sanitized_err = sanitize_error_message(ep["unresolved_schema_error"])
            self._record_result(
                ep,
                "MASS_ASSIGNMENT",
                Verdict.INCONCLUSIVE,
                f"Schema could not be resolved safely: {sanitized_err}; no request was sent",
                evidence={"reason_category": "unresolved_reference", "requests_attempted": 0, "requests_sent": 0},
            )
            return None
        if str(ep.get("method", "")).upper() not in self.WRITE_METHODS:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.SKIPPED,
                                "Only explicitly allowlisted reversible PATCH/PUT checks are supported; no method substitution or request was made",
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0,
                                          "requests_sent": 0, "safety_signal": "method"})
            return None
        operation_key = self._operation_key(ep)
        if self._writes_halted_reason:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.SKIPPED, self._writes_halted_reason,
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0})
            return None
        if not self.allow_write_tests:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.SKIPPED,
                                "State-changing checks are disabled; pass --allow-write-tests to opt in",
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0})
            return None
        if operation_key not in self.write_allowlist:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.SKIPPED,
                                "Endpoint is not in the explicit, case-sensitive write-test allowlist",
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0})
            return None
        schema = ep.get("request_schema")
        if not isinstance(schema, dict) or not schema:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.SKIPPED,
                                "No request schema is available; no write was sent")
            return None
        content_type = str(ep.get("request_content_type") or "").split(";", 1)[0].strip().lower()
        allowed_types = {"application/json"} if ep["method"].upper() == "PUT" else {
            "application/json", "application/merge-patch+json"}
        if content_type not in allowed_types:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.SKIPPED,
                                "Only object application/json and application/merge-patch+json are supported; "
                                "JSON Patch operation arrays and arbitrary vendor formats are not implemented",
                                evidence={"reason_category": "detector_unimplemented", "requests_attempted": 0})
            return None
        readback = self._readback_for(ep, all_endpoints)
        if (not readback or not readback.get("path")
                or str(readback.get("method", "GET")).upper() != "GET"):
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.INCONCLUSIVE,
                                "An independent GET readback mapping is required; no write was sent")
            return None
        risk = self._operation_read_risk(self._readback_endpoint(ep, readback))
        if risk:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.SKIPPED,
                                "Unsafe readback: " + risk["safety_reason"],
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0,
                                          "requests_sent": 0, **risk})
            return None
        field_map = readback.get("field_map")
        if not isinstance(field_map, dict) or not field_map:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.INCONCLUSIVE,
                                "An explicit non-empty field_map is required; no write was sent")
            return None
        try:
            generated = self._normalise_mutation_cases(schema)
        except ValueError as exc:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.INCONCLUSIVE,
                                f"A valid baseline could not be generated: {exc}; no write was sent")
            return None
        cases = [case for case in generated if case["field_path"] in field_map]
        generated_paths = {case["field_path"] for case in cases}
        unverified = [f"{name}: no mutation case was generated" for name in field_map if name not in generated_paths]
        verified_safe: List[str] = []
        tested: List[str] = []
        case_summaries: List[Dict[str, Any]] = []
        for p in ep.get("parameters", []) or []:
            if not isinstance(p, dict):
                continue
            loc = p.get("in")
            p_name = p.get("name", "")
            if loc == "header" and str(p_name).lower() in {"authorization", "accept", "content-type"}:
                continue
            # Distinct name: ``schema`` above is the request body schema.
            param_schema = p.get("schema", {}) if isinstance(p.get("schema"), dict) else {}
            p_type = param_schema.get("type", p.get("type"))
            configured_val = self._operation_parameter_values(ep, "visitor").get(p_name)
            is_array = (p_type == "array" or "items" in p or "items" in param_schema
                        or p.get("collectionFormat") or isinstance(configured_val, list))
            is_object = (p_type == "object" or "properties" in p or "properties" in param_schema
                         or isinstance(configured_val, dict))
            if loc == "cookie":
                self._record_result(
                    ep, "MASS_ASSIGNMENT", Verdict.INCONCLUSIVE,
                    f"Cookie parameter '{p_name}' serialization is not supported for {ep['method']} write operations; no write was sent",
                    evidence={"reason_category": "invalid_input", "requests_attempted": 0, "requests_sent": 0}
                )
                return None
            if loc == "header" and (is_array or is_object):
                kind = "array" if is_array else "object"
                self._record_result(
                    ep, "MASS_ASSIGNMENT", Verdict.INCONCLUSIVE,
                    f"Header {kind} parameter '{p_name}' serialization is not supported for {ep['method']} write operations; no write was sent",
                    evidence={"reason_category": "invalid_input", "requests_attempted": 0, "requests_sent": 0}
                )
                return None
        try:
            mutation_url = self._build_url(ep, "visitor")
            read_ep = self._readback_endpoint(ep, readback)
            readback_url = self._build_url(read_ep, "visitor", readback.get("parameter_values"))
            self._build_request_headers(read_ep, "visitor", "visitor", readback.get("parameter_values"))
        except (ParameterSerializationError, RemoteRefError) as exc:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.INCONCLUSIVE, str(exc),
                                evidence={"reason_category": "invalid_input", "requests_attempted": 0})
            return None
        risk = self._read_request_risk("GET", readback_url)
        if risk:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.SKIPPED,
                                "Unsafe readback: " + risk["safety_reason"],
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0,
                                          "requests_sent": 0, **risk})
            return None

        if not self._has_patch_state_authority():
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.INCONCLUSIVE,
                                "Authoritative resource state cannot be verified; no write was sent. "
                                "Ordinary HTTP readbacks and consistency declarations are insufficient.",
                                evidence={"reason_category": "safety_policy", "requests_attempted": 0,
                                          "requests_sent": 0, "rollback_verified": False,
                                          "recovery_sent": False, "safety_signal": "unverified_state_authority"})
            return None
        return {
            "operation_key": operation_key, "content_type": content_type, "readback": readback,
            "field_map": field_map, "cases": cases, "mutation_url": mutation_url,
            "unverified": unverified, "verified_safe": verified_safe, "tested": tested,
            "case_summaries": case_summaries,
        }

    def _mass_assignment_case(self, ep: Dict[str, Any], plan: Dict[str, Any], case: Dict[str, Any]) -> bool:
        """Test one field under the resource lock; True when a final result was recorded."""
        operation_key = plan["operation_key"]
        content_type = plan["content_type"]
        readback = plan["readback"]
        field_map = plan["field_map"]
        mutation_url = plan["mutation_url"]
        unverified = plan["unverified"]
        verified_safe = plan["verified_safe"]
        tested = plan["tested"]
        case_summaries = plan["case_summaries"]
        field_path = case["field_path"]
        try:
            read_url, before_http = self._readback_result(ep, readback, "visitor")
        except (ParameterSerializationError, RemoteRefError) as exc:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.INCONCLUSIVE, str(exc))
            return True
        if before_http.error:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.ERROR,
                                f"Read-before-write failed: {before_http.error}",
                                evidence={"readback_url": read_url, "before": self._safe_body(before_http)})
            return True
        before = self._verified_patch_document(before_http, ep, mutation_url, readback)
        if before is None:
            unverified.append(f"{field_path}: readback requires a complete HTTP 200 JSON object matching independently verified authoritative state")
            return False
        try:
            snapshot = (prepare_patch(before, case, readback, method="PUT")
                        if ep["method"].upper() == "PUT" else prepare_patch(before, case, readback))
            if not snapshot.matches(before):
                raise ValueError("original readback snapshot cannot be verified")
            # Merge Patch null members remove fields; they cannot restore an
            # explicitly present null from an object snapshot.
            def has_null_member(value):
                if isinstance(value, dict):
                    return any(item is None or has_null_member(item) for item in value.values())
                return False  # Arrays replace as complete values.
            if content_type == "application/merge-patch+json" and has_null_member(snapshot.restore):
                raise ValueError("Merge Patch cannot restore present null object members")
            if content_type == "application/merge-patch+json":
                ensure_reversible_merge_patch(snapshot)
        except (ValueError, KeyError, TypeError) as exc:
            unverified.append(f"{field_path}: {exc}; no write was sent")
            return False

        # Recheck the authority immediately before transport; it may
        # become unavailable while preparing the reversible snapshot.
        if self._verified_patch_document(before_http, ep, mutation_url, readback) is None:
            unverified.append(f"{field_path}: authoritative initial state became unavailable; no write was sent")
            return False
        tested.append(field_path)
        transaction = self._execute_patch_case(ep, mutation_url, readback, snapshot)
        mutation = transaction["mutation"]
        after = transaction["after"]
        exists, value = get_path(after or {}, snapshot.read_path)
        persisted = exists and json_values_equal(value, snapshot.target)
        evidence = {
            "field": field_path, "readback_field": field_map[field_path],
            "target_url": mutation_url,
            "readback_url": read_url,
            "request_content_type": (
                "application/json"
                if str(ep.get("request_content_type") or "application/json").lower() == "application/json"
                else str(ep.get("request_content_type") or "application/json")
            ),
            "snapshot_fields": list(snapshot.restore),
            "verification_scope": "Authoritatively checked full readback document except explicitly ignored volatile paths",
            "ignored_readback_paths": readback.get("ignore_readback_paths", []),
            "mutation": self._safe_body(mutation),
            "after": self._safe_body(transaction["after_http"]),
            "rollback": self._safe_body(transaction["rollback"]),
            "restored": self._safe_body(transaction["restored"]),
            "rollback_verified": transaction["rollback_verified"],
            "recovery_sent": transaction["recovery_sent"],
            "tested_fields": list(tested),
            "untested_fields": [name for name in field_map if name not in tested],
            "readback_consistency": readback.get("consistency", "unspecified"),
        }
        case_summaries.append({
            "field": field_path, "readback_field": field_map[field_path],
            "persisted": persisted,
            "rollback_verified": transaction["rollback_verified"],
            "recovery_sent": transaction["recovery_sent"],
        })
        if persisted:
            finding: Dict[str, Any] = {
                "type": "Mass Assignment (independent readback confirmed)",
                "cwe": "CWE-915", "severity": "Critical", "endpoint": operation_key,
                "target_url": mutation_url,
                "details": f"Privilege field '{field_path}' persisted after mutation",
                "injected_payload": {field_path: snapshot.target},
                "evidence": evidence,
            }
            with self._result_lock:
                self.stats["mass_assignment_confirmed"] += 1
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.CONFIRMED,
                                finding["details"], evidence, finding)
            if self._writes_halted_reason:
                self._record_result(ep, "ROLLBACK", Verdict.ERROR,
                                    self._writes_halted_reason, evidence)
            return True
        if self._writes_halted_reason:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.ERROR,
                                self._writes_halted_reason, evidence)
            return True
        if transaction["failure"] or mutation.error or mutation.status == 0 or mutation.status >= 500:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.ERROR,
                                "Mutation outcome was ambiguous; recovery was verified. "
                                + str(transaction["failure"] or mutation.error or mutation.status), evidence)
            return True
        if after is None:
            unverified.append(f"{field_path}: invalid read-after-write; original snapshot restored")
            return False
        if not snapshot.matches(after):
            unverified.append(f"{field_path}: unexpected state change; original snapshot restored")
            return False
        if readback.get("consistency") != "strong":
            unverified.append(f"{field_path}: unchanged state is not conclusive without strongly consistent readback")
            return False
        if mutation.status in self.AUTH_DENIAL_STATUSES:
            verified_safe.append(field_path)
            return False
        assessment = (ResponseDiffEngine.classify_response(mutation.status, mutation.body)
                      if mutation.status != 204 else {"kind": ResponseDiffEngine.RESPONSE_VALID})
        if mutation.ok and assessment.get("kind") == ResponseDiffEngine.RESPONSE_VALID:
            verified_safe.append(field_path)
        else:
            unverified.append(f"{field_path}: mutation was rejected or returned a business error")
        return False

    def _record_mass_assignment_summary(self, ep: Dict[str, Any], plan: Dict[str, Any]) -> None:
        """Record SECURE only when every configured field was verified safe."""
        readback = plan["readback"]
        field_map = plan["field_map"]
        mutation_url = plan["mutation_url"]
        unverified = plan["unverified"]
        verified_safe = plan["verified_safe"]
        tested = plan["tested"]
        case_summaries = plan["case_summaries"]
        evidence = {"tested_fields": tested, "safe_fields": verified_safe, "unverified": unverified,
                    "configured_fields": list(field_map), "target_url": mutation_url,
                    "cases": case_summaries,
                    "rollback_verified": all(case["rollback_verified"] is True for case in case_summaries) if case_summaries else None,
                    "recovery_sent": any(case["recovery_sent"] for case in case_summaries),
                    "ignored_readback_paths": readback.get("ignore_readback_paths", [])}
        if verified_safe and not unverified and len(verified_safe) == len(field_map):
            with self._result_lock:
                self.stats["raw_filtered_count"] += 1
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.SECURE,
                                "Strongly consistent readback showed no persistence for all configured fields", evidence)
        else:
            self._record_result(ep, "MASS_ASSIGNMENT", Verdict.INCONCLUSIVE,
                                "; ".join(unverified) or "No configured mutation case could be executed safely", evidence)

    def _audit_bola_task(self, ep: Dict[str, Any]) -> None:
        # A worker must report its own error while transport accounting is still
        # available in that thread. Reused workers start with a fresh check.
        self._begin_check_accounting()
        with self._tracking_generated_values(ep):
            try:
                self.audit_endpoint_bola(ep)
            except Exception as exc:
                self._record_task_error(ep, "BOLA", exc)

    def _plan_read_decision(self, entry: Dict[str, Any], ep: Mapping[str, Any], fields: List[Dict[str, Any]]) -> None:
        """Add the read policy classification of ``ep`` to its plan entry (RC-3).

        ``risk_class`` goes into the entry; ``authorization_source`` and ``authorization_ineffective``
        go into ``fields`` (one dict per plan entry, by position) and are attached after the plan is
        sanitized: they hold fixed codes only, and the sanitizer redacts every key named like
        "authorization" as a credential.
        """
        decision = self._read_decision(ep)
        entry["risk_class"] = decision["risk_class"]
        if decision["allowed"]:
            fields[-1]["authorization_source"] = decision["authorization_source"]
        if decision["authorization_ineffective"]:
            fields[-1]["authorization_ineffective"] = True

    def build_plan(self) -> Dict[str, Any]:
        """Inspect local specification/configuration only; this never makes requests."""
        self._ensure_parser_auth()
        entries = []
        authorization_fields: List[Dict[str, Any]] = []
        for ep in self.parser.get_endpoints():
            key = self._operation_key(ep)
            readback = self.readback_config.get(key, {})
            entry: Dict[str, Any] = {"endpoint": key, "check": "UNSUPPORTED", "writes_enabled": False}
            authorization_fields.append({})
            if ep.get("unresolved_schema_error"):
                sanitized_err = sanitize_error_message(ep["unresolved_schema_error"])
                entry["check"] = "INCONCLUSIVE"
                entry["reason_category"] = "unresolved_reference"
                entry["reason"] = f"Schema could not be resolved safely: {sanitized_err}; no request was sent"
                entry["writes_enabled"] = False
                entries.append(entry)
                continue
            if ep["method"] == "GET" or (ep["method"] == "POST" and self._is_read_only_post(ep)):
                entry["check"] = "BOLA"
                policy = self.bola_config.get(key, {})
                post_bodies = self._post_bodies(policy) if ep["method"] == "POST" else None
                if ep["method"] == "POST":
                    entry["method"] = "POST"
                    entry["request_body_configured"] = post_bodies is not None
                risk = self._operation_read_risk(ep)
                parameter_error = None
                if not risk:
                    try:
                        risk = (self._request_risk(ep["method"], self._build_url(ep, "owner"))
                                or self._request_risk(ep["method"], self._build_url(ep, "visitor")))
                    except (ParameterSerializationError, RemoteRefError) as exc:
                        parameter_error = str(exc)
                if not risk and post_bodies is not None:
                    # The scan refuses a declared read-only POST whose body asks for a write.
                    risk = read_only_body_risk(post_bodies[0]) or read_only_body_risk(post_bodies[1])
                selector = self._has_object_selector(ep) or (
                    post_bodies is not None and self._body_selects_object(post_bodies[0]))
                self._plan_read_decision(entry, ep, authorization_fields)
                if risk:
                    entry.update({"safety_blocked": True, "reason_category": "safety_policy",
                                  "reason": risk["safety_reason"], "safety_signal": risk["safety_signal"]})
                elif ep["method"] == "POST" and post_bodies is None:
                    entry.update({"safety_blocked": True, "reason_category": "invalid_input",
                                  "reason": "Read-only POST requires a 'body' or 'identity_bodies.owner' policy; no request will be sent"})
                elif not selector and (
                    ep.get("security") or self._is_admin_endpoint(ep)
                    or self.bola_config.get(key, {}).get("private_data_paths")
                    or self.bola_config.get(key, {}).get("required_role")
                ):
                    entry.update({"check": "COLLECTION_AUTHORIZATION",
                                  "reason": "Read-only evidence comparison; missing private-data or role policy remains inconclusive"})
                elif not selector:
                    entry.update({"reason_category": "not_applicable",
                                  "reason": "No object selector was found; this operation is not applicable to the current object-level detector"})
                elif parameter_error:
                    entry.update({"reason_category": "invalid_input", "reason": parameter_error})
                roles = self.identities.get("roles")
                if (not entry.get("safety_blocked") and isinstance(roles, dict) and roles
                        and isinstance(policy.get("required_role"), str) and policy["required_role"].strip()):
                    # Role names are local configuration labels, never credentials.
                    entry["rbac_probe_roles"] = sorted(str(name) for name in roles)
            elif ep["method"] in self.WRITE_METHODS:
                entry.update({
                    "check": "MASS_ASSIGNMENT",
                    "writes_enabled": (self.allow_write_tests and key in self.write_allowlist
                                       and self._has_patch_state_authority()),
                    "content_type": ep.get("request_content_type"),
                    "readback_path": readback.get("path"),
                    "configured_fields": list(readback.get("field_map", {})),
                    "readback_consistency": readback.get("consistency", "unspecified"),
                })
                if self.allow_write_tests and key in self.write_allowlist and not self._has_patch_state_authority():
                    entry.update({"safety_blocked": True, "reason_category": "safety_policy",
                                  "safety_signal": "unverified_state_authority",
                                  "reason": "Authoritative resource state cannot be verified; no write will be sent"})
                if isinstance(readback, dict) and readback.get("path"):
                    read_ep = self._readback_endpoint(ep, readback)
                    risk = self._operation_read_risk(read_ep)
                    if not risk and read_ep["method"] == "GET":
                        try:
                            risk = self._read_request_risk("GET", self._build_url(read_ep, "visitor", readback.get("parameter_values")))
                        except (ParameterSerializationError, RemoteRefError):
                            pass
                    if risk:
                        entry.update({"writes_enabled": False, "safety_blocked": True,
                                      "reason_category": "safety_policy", "reason": "Unsafe readback: " + risk["safety_reason"],
                                      "safety_signal": risk["safety_signal"]})
            else:
                entry.update({"reason_category": "detector_unimplemented",
                              "reason": f"No detector is implemented for {ep['method']}"})
                if ep["method"] == "HEAD":
                    # No HEAD request is sent; the plan still shows what the read-only policy decides.
                    self._plan_read_decision(entry, ep, authorization_fields)
                    risk = self._operation_read_risk(ep)
                    if not risk:
                        try:
                            risk = (self._request_risk("HEAD", self._build_url(ep, "owner"))
                                    or self._request_risk("HEAD", self._build_url(ep, "visitor")))
                        except (ParameterSerializationError, RemoteRefError):
                            risk = None
                    if risk:
                        entry.update({"safety_blocked": True, "safety_reason": risk["safety_reason"],
                                      "safety_signal": risk["safety_signal"]})
            if key in self.bopla_config:
                policy = self.bopla_config[key]
                entry["property_check"] = "BOPLA"
                entry["property_policy_valid"] = not validate_bopla_policy(policy)
                entry["property_fields"] = [rule.get("path") for rule in policy.get("fields", [])
                                             if isinstance(rule, dict)] if isinstance(policy, dict) else []
                if not entry["property_policy_valid"]:
                    entry.update({"safety_blocked": True, "reason_category": "invalid_input",
                                  "reason": "Invalid property policy; no request will be sent"})
            entries.append(entry)
        plan: Dict[str, Any] = {"mode": "DRY_RUN", "requests_sent": 0,
                                "note": "Local plan only; not a successful scan or a recovery guarantee",
                                "target": self.target_base_url}
        warnings = target_path_warnings(self.target_base_url)
        if warnings:
            # Only when there is one, so that the plan of an ordinary target keeps its exact shape.
            plan["target_warnings"] = warnings
        sanitized = sanitize_record(plan, self.include_sensitive_evidence, self._secret_values,
                                    credential_values=self._configured_secrets)
        # The authorization records hold sanitized operation keys and fixed codes only; they are added
        # after the plan is sanitized, whose key-name rule reads "authorization" as a credential (RC-2, RC-3).
        sanitized["operations"] = [{**self._safe_operation_record(entry["endpoint"], entry), **fields}
                                   for entry, fields in zip(entries, authorization_fields)]
        if self.target_path_authorization:
            sanitized["target_path_authorization"] = dict(self.target_path_authorization)
        sanitized["read_authorization"] = self.read_authorization_record()
        return sanitized

    def run(self) -> None:
        self._ensure_parser_auth()
        endpoints = self.parser.get_endpoints()
        self.stats["total_endpoints"] = len(endpoints)
        print("=" * 68)
        print(f"GrantTrace {__version__} safety-first audit")
        print(f"Specification: {self.parser.version} | endpoints: {len(endpoints)}")
        print(
            "Write tests: "
            + ("ENABLED with independent state authority" if self.allow_write_tests and self._has_patch_state_authority()
               else "BLOCKED (no state authority)" if self.allow_write_tests else "DISABLED (read-only mode)")
        )
        print("=" * 68)

        get_endpoints = [ep for ep in endpoints if ep["method"] == "GET" or self._is_read_only_post(ep)]
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_ep = {executor.submit(self._audit_bola_task, ep): ep for ep in get_endpoints}
            for future in as_completed(future_to_ep):
                ep = future_to_ep[future]
                try:
                    future.result()
                except Exception as exc:  # A task must always become a reportable error.
                    self._record_task_error(ep, "BOLA", exc)

        # State-changing checks are deliberately serial to prevent readback
        # attribution races between endpoints that share a resource.
        for ep in endpoints:
            self._start_refusal_batch()  # each endpoint's records start without earlier refusals
            try:
                if ep["method"] in self.WRITE_METHODS:
                    with self._tracking_generated_values(ep):
                        self.audit_endpoint_mass_assignment(ep, endpoints)
                elif ep["method"] != "GET" and ep.get("unresolved_schema_error"):
                    # A failed path-item reference hides which operations exist
                    # (method UNKNOWN). Keep it INCONCLUSIVE like other unresolved
                    # operations; a skipped "unsupported method" would let
                    # --fail-on-error pass an unaudited path.
                    sanitized_err = sanitize_error_message(ep["unresolved_schema_error"])
                    self._record_result(
                        ep, "BOLA", Verdict.INCONCLUSIVE,
                        f"Schema could not be resolved safely: {sanitized_err}; no request was sent",
                        {"requests_attempted": 0, "requests_sent": 0, "reason_category": "unresolved_reference"},
                    )
                elif self._is_read_only_post(ep):
                    pass  # Audited (or refused with a recorded reason) by the read-only BOLA workers.
                elif ep["method"] != "GET":
                    self._record_result(
                        ep,
                        "UNSUPPORTED",
                        Verdict.SKIPPED,
                        f"No detector is implemented for {ep['method']}",
                    )
            except Exception as exc:
                self._record_task_error(ep, "MASS_ASSIGNMENT", exc)

        self._finalise_coverage()
        print("\n" + "=" * 68)
        print(f"Confirmed vulnerabilities: {self.stats['confirmed']}")
        print(f"Errors: {self.stats['error_count']} | inconclusive: {self.stats['inconclusive_count']}")
        print(
            f"Attempted coverage: {self.stats['coverage_pct']:.1f}% | "
            f"conclusive coverage: {self.stats['conclusive_coverage_pct']:.1f}%"
        )
        print("=" * 68)

