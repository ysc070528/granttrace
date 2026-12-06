"""HTTP transport for audit requests: one send, shared throttling, rate-limit policy.

The auditor decides what to send and records what happened; this module moves
bytes and is the last place the read-only request policy is applied. Every
request is checked as urllib is about to send it, after any retry or URL
unwrapping, in the method spelling that is sent (see HttpTransport for the
policy layers and their trust boundary). Redirects are returned to the caller
instead of being followed, so credentials are never forwarded to another
location. Responses are read up to a fixed size and reported as truncated
beyond it. ``send`` never raises: a failed or refused request becomes an
``HTTPResult`` with ``status=0`` and an error message.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from granttrace import __version__
from granttrace.models import HTTPResult
from granttrace.scan_safety import (
    InvalidHttpMethod,
    canonical_http_method,
    concrete_request_risk,
    invalid_method_risk,
    method_override_risk,
    query_write_risk,
    read_only_body_risk,
    target_path_authorization_matches,
    target_path_risk,
    write_method_override_risk,
)

# An additional, refusal-only request policy: guard(method, url) receives the
# canonical method and the URL urllib will send. It returns None to add no
# refusal, or a mapping whose "safety_reason" is a non-empty string to refuse.
# Any other value, or an exception, refuses the request. A guard cannot allow a
# request that the base policy refuses.
RequestGuard = Callable[[str, str], Optional[Mapping[str, str]]]
_UNCHECKED_REFUSAL = "Read-only safety policy could not check the request; no request was sent"
_METHOD_OVERRIDE_REASON = ("Read-only safety policy blocked a request with a header that overrides the HTTP method "
                           "to one that can change state; no request was sent")

# Where a refusal was decided; recorded as HTTPResult.refusal["policy_layer"].
LAYER_REQUEST = "transport_request"  # method-override headers, read bodies, write query strings, write POST bodies
LAYER_BASE = "transport_base"  # the method token, write authorization and the concrete-request policy
LAYER_GUARD = "transport_guard"  # the optional, refusal-only request_guard

# The methods the auditor uses to read; every other method is a write that needs a WriteAuthorization.
_READ_METHODS = frozenset({"GET", "HEAD", "POST"})
# GET and HEAD have no body (RFC 9110 sections 9.3.1 and 9.3.2: a body has no defined meaning
# and some implementations reject or misread it); POST carries the declared read-only query.
_BODYLESS_METHODS = frozenset({"GET", "HEAD"})
_READ_BODY_REASON = ("Read-only safety policy blocked a GET or HEAD request that carries a body or announces one "
                     "in its headers; no request was sent")
_WRITE_REASON = ("Transport write policy blocked a request whose method is not GET, HEAD or POST without an "
                 "explicit, unused write authorization for this method and URL; no request was sent")


class WriteAuthorization:
    """Explicit permission to send one request with one state-changing method to one URL.

    ``HttpTransport`` sends GET, HEAD and POST under the read-only rules and refuses every other
    method unless ``send`` receives an authorization that names exactly the canonical method and
    the URL urllib sends. An authorization is used up by the first request it lets through, so it
    cannot be replayed; a refused request does not use it. It does not relax any other rule
    (method-override headers, the request guard). It cannot name GET, HEAD or POST: a read
    request is never authorized to write. ``repr`` does not show the URL.
    """

    __slots__ = ("_method", "_url", "_used", "_lock")

    def __init__(self, method: str, url: str) -> None:
        canonical = canonical_http_method(method)  # InvalidHttpMethod is a ValueError
        if canonical in _READ_METHODS:
            raise ValueError("a write authorization cannot name GET, HEAD or POST")
        if not isinstance(url, str) or not str.strip(url):
            raise ValueError("a write authorization needs the URL it allows")
        self._method = canonical
        self._url = str.__str__(url)
        self._used = False
        self._lock = threading.Lock()

    @property
    def method(self) -> str:
        return self._method

    @property
    def url(self) -> str:
        return self._url

    def allows(self, method: str, url: str) -> bool:
        """Whether this unused authorization names exactly ``method`` and ``url``."""
        with self._lock:
            return not self._used and method == self._method and url == self._url

    def use(self, method: str, url: str) -> bool:
        """Use this authorization for ``method`` and ``url``; True only the first time it matches."""
        with self._lock:
            if self._used or method != self._method or url != self._url:
                return False
            self._used = True
            return True

    def __repr__(self) -> str:
        return f"WriteAuthorization(method={self._method!r})"

    # A copy would be a second unused authorization for the same write, so neither copying nor
    # serialization is supported; create one authorization per request instead.
    def __copy__(self) -> "WriteAuthorization":
        raise TypeError("a WriteAuthorization cannot be copied; create one for each request")

    def __deepcopy__(self, memo: Any) -> "WriteAuthorization":
        raise TypeError("a WriteAuthorization cannot be copied; create one for each request")

    def __reduce_ex__(self, protocol: Any) -> Any:
        raise TypeError("a WriteAuthorization cannot be serialized")


def _announces_body(headers: Mapping[str, str]) -> bool:
    """True when the headers frame a body: any Transfer-Encoding, or a Content-Length other than 0."""
    for name, value in headers.items():
        key = str(name).strip().lower()
        if key == "transfer-encoding":
            return True
        if key == "content-length" and str(value).strip() != "0":
            return True
    return False


def read_body_risk() -> Dict[str, str]:
    """The refusal for a GET or HEAD request that carries or announces a body."""
    return {"safety_reason": _READ_BODY_REASON, "safety_signal": "request_body"}


def request_refusal_risk(method: str, url: str, headers: Mapping[str, str],
                         data: Optional[Any]) -> Optional[Dict[str, str]]:
    """The request rules as a decision (``safety_reason`` and ``safety_signal``), or None.

    The same rules as configuration validation and the auditor's request check
    (granttrace.scan_safety), applied by ``send`` to the request urllib is about to
    send, so they hold however the auditor was built and whatever changed after
    it was built: no request may carry a header that overrides the HTTP method
    to one that can change state; a GET or HEAD request carries no body and no
    header that announces one; no read request (GET, HEAD, or POST, which the
    auditor sends only to operations declared read-only) may carry a query
    string that asks for a write; and no POST may carry a body that asks for a
    write. Authorized writes (see WriteAuthorization) keep their bodies and
    queries.
    """
    if any(method_override_risk(str(name), str(value)) for name, value in headers.items()):
        return {"safety_reason": _METHOD_OVERRIDE_REASON, "safety_signal": "method_override_header"}
    try:
        method = canonical_http_method(method)
    except InvalidHttpMethod:
        return invalid_method_risk()
    if method in _BODYLESS_METHODS and (data is not None or _announces_body(headers)):
        return read_body_risk()
    if method not in _READ_METHODS:
        # An authorized write names one method; it may not ask the server to run another one.
        override = write_method_override_risk(method, url, data)
        if override:
            return override
    if method in _READ_METHODS:
        query = query_write_risk(url)
        if query:
            return dict(query)
    if method == "POST" and data is not None:
        risk = read_only_body_risk(data)
        if risk:
            return dict(risk)
    return None


def write_authorization_risk(method: str, url: str, authorization: object) -> Optional[Dict[str, str]]:
    """The write-authorization decision for one request, or None; never raises.

    GET, HEAD and POST need no authorization and must not carry one: an authorization is only
    ever for the write it names. Any other valid method needs an unused WriteAuthorization for
    exactly this canonical method and URL.
    """
    try:
        method = canonical_http_method(method)
    except InvalidHttpMethod:
        return invalid_method_risk()
    if authorization is None and method in _READ_METHODS:
        return None
    if (isinstance(authorization, WriteAuthorization) and method not in _READ_METHODS
            and authorization.allows(method, url)):
        return None
    return {"safety_reason": _WRITE_REASON, "safety_signal": "write_authorization"}


def request_refusal(method: str, url: str, headers: Mapping[str, str], data: Optional[Any]) -> Optional[str]:
    """Why a request must not leave this transport under the request rules, or None.

    The reason of ``request_refusal_risk``; kept for callers of the string form.
    """
    risk = request_refusal_risk(method, url, headers, data)
    return None if risk is None else risk["safety_reason"]


def _plain_text(value: object) -> Optional[str]:
    """A non-blank ``str`` value as a plain ``str`` copy, or None; never raises.

    The base ``str`` methods are used, so a ``str`` subclass cannot raise or
    change its text after the check.
    """
    if not isinstance(value, str):
        return None
    text = str.__str__(value)
    return text if str.strip(text) else None


def refusal_decision(decision: object, layer: str) -> Dict[str, str]:
    """A structured refusal from any decision value; it never raises.

    A mapping with a non-blank ``safety_reason`` keeps its reason and signal.
    Anything else (another type, a mapping without a usable reason, a mapping
    whose lookups raise) still refuses, with the generic "could not check"
    reason and the ``policy_error`` signal.
    """
    try:
        if isinstance(decision, Mapping):
            reason = _plain_text(decision.get("safety_reason"))
            if reason is not None:
                signal = _plain_text(decision.get("safety_signal")) or "unspecified"
                return {"safety_reason": reason, "safety_signal": signal, "policy_layer": layer}
    except Exception:
        pass
    return {"safety_reason": _UNCHECKED_REFUSAL, "safety_signal": "policy_error", "policy_layer": layer}


def _refused(refusal: Dict[str, str]) -> HTTPResult:
    return HTTPResult(status=0, body="", error=refusal["safety_reason"], refusal=refusal)


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return 30x to the detector instead of forwarding credentials."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _register_socket(tracker: threading.local, sock: Any) -> None:
    sockets = getattr(tracker, "sockets", None)
    if isinstance(sockets, list) and isinstance(sock, socket.socket):
        sockets.append(sock)


class _TrackedHTTPHandler(urllib.request.HTTPHandler):
    """Record underlying sockets per request thread so wall-clock watchdogs can wake slow drips."""

    def __init__(self, tracker: threading.local) -> None:
        super().__init__()
        self._tracker = tracker

    def http_open(self, req):  # noqa: ANN001
        tracker = self._tracker

        class _Conn(http.client.HTTPConnection):
            def connect(self) -> None:
                super().connect()
                _register_socket(tracker, self.sock)

        return self.do_open(_Conn, req)


class _TrackedHTTPSHandler(urllib.request.HTTPSHandler):
    """Record underlying TLS sockets per request thread so wall-clock watchdogs can wake slow drips."""

    def __init__(self, context: ssl.SSLContext, tracker: threading.local) -> None:
        super().__init__(context=context)
        self._context = context
        self._tracker = tracker

    def https_open(self, req):  # noqa: ANN001
        tracker = self._tracker

        class _Conn(http.client.HTTPSConnection):
            def connect(self) -> None:
                super().connect()
                _register_socket(tracker, self.sock)

        return self.do_open(_Conn, req, context=self._context)


def _abort_socket(sock: Any) -> None:
    if not isinstance(sock, socket.socket):
        return
    try:
        socket.socket.shutdown(sock, socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _response_socket(response: Any) -> Optional[socket.socket]:
    fp = getattr(response, "fp", None)
    raw = getattr(fp, "raw", fp)
    sock = getattr(raw, "_sock", None)
    return sock if isinstance(sock, socket.socket) else None


def _nothing() -> None:
    return None


class HttpTransport:
    """Send audit requests after two independent policy decisions; either refusal wins.

    1. The base policy always runs and cannot be switched off through this
       class's configuration: the method must be a single RFC 9110 token (it is
       checked and sent in one canonical upper-case spelling), and a GET, HEAD
       or POST must not have an ambiguous URL or a state-changing concrete path
       below ``base_url`` (granttrace.scan_safety.concrete_request_risk); a ``base_url``
       whose own path names an action refuses every request unless the transport
       was built with ``allow_action_base_path``. It depends
       only on granttrace.scan_safety and on ``base_url``, which is fixed when the
       transport is built; not on ``request_guard`` and not on any auditor
       method. ``base_url`` is the operator's configured target: its own path
       is not read as data, everything after it is. Without it the whole path
       is checked, which is stricter. The request rules
       (``request_refusal_risk``: method-override headers, write query strings,
       write POST bodies) are part of the base policy as well and run first.
       Every rule reads the request urllib sends (``request_decision``), not
       the caller's arguments.
    2. ``request_guard`` (optional) adds refusals only; see RequestGuard. The
       auditor installs its specification-aware check here (documented
       templates whose metadata names a write), so that layer follows the
       auditor's own, overridable, policy methods.

    A refused request opens no connection and runs neither callback.

    Trust boundary: these are guarantees for the supported configuration and
    extension points (constructor arguments, ``request_guard``, the auditor's
    documented overrides). They are not a sandbox: code running in the same
    Python process can replace this class or its methods, patch
    granttrace.scan_safety, or open connections without this transport. Overriding
    the auditor's private policy methods (``_request_risk``,
    ``_transport_request_risk`` and the like) is not a supported extension: it
    changes only the auditor's additional layer, never the base policy.

    Writes: the read-only rules apply to GET, HEAD and POST, the methods the
    auditor reads with; a GET or HEAD never carries a body. Every other valid
    method (PATCH, PUT, DELETE, OPTIONS, TRACE, WebDAV and extension methods)
    is refused unless ``send`` receives a WriteAuthorization for exactly that
    method and the URL urllib sends; the authorization is used once and relaxes
    no other rule. The auditor issues one only under its write gates. POST is
    not a write here: it is sent when its path and body pass the read-only
    rules, because this class cannot see the operator's ``read_only``
    declaration; the auditor refuses a POST to an operation not declared
    read-only.
    """

    # Rate limiting: only idempotent reads are retried. A write may already have
    # been applied, so its outcome stays with the transaction's own recovery.
    RETRYABLE_METHODS = {"GET", "HEAD"}
    RATE_LIMIT_RETRIES = 2
    RATE_LIMIT_BACKOFF = 1.0  # Seconds before the first retry without Retry-After; doubles after.
    MAX_RETRY_WAIT = 30.0  # A longer requested wait fails closed with the original response.

    def __init__(
        self,
        *,
        request_delay: float,
        request_timeout: float,
        max_response_bytes: int,
        insecure_ssl: bool,
        request_guard: Optional[RequestGuard] = None,
        base_url: str = "",
        allow_action_base_path: Union[bool, str] = False,
        read_clearances: Iterable[str] = (),
        post_guard: Optional[RequestGuard] = None,
        read_guard: Optional[RequestGuard] = None,
        trust_env_proxy: bool = False,
    ) -> None:
        self.request_guard = request_guard
        # Asked about every POST before request_guard, fixed when the transport is built: the auditor
        # passes its declaration check here so that a subclass that overrides the auditor's policy
        # methods, or calls the transport directly, still sends only declared read-only POSTs.
        self._post_guard = post_guard
        # Asked about every GET and HEAD, fixed when the transport is built: the auditor passes its read
        # policy decision here (RC-1: an UNKNOWN or refused documented read), so that overriding the
        # auditor's policy methods, or calling the transport directly, does not open it either.
        self._read_guard = read_guard
        self._base_url = str(base_url or "")
        # Documented GET/HEAD templates whose metadata cleared an action homograph or a singular
        # resource name (granttrace.scan_safety.read_clearance). Fixed here like base_url; without them
        # every such concrete path is refused.
        self._read_clearances = tuple(str(template) for template in read_clearances)
        # The base path is not read as data on every request, so a base path that itself names an
        # action (/admin/impersonate) refuses every request unless the operator opted in.
        self._base_path_risk = None if (not self._base_url or target_path_authorization_matches(
            self._base_url, allow_action_base_path)) else target_path_risk(self._base_url)
        self.request_delay = request_delay
        self.request_timeout = request_timeout
        self.max_response_bytes = max_response_bytes
        self.insecure_ssl = bool(insecure_ssl)
        self.trust_env_proxy = bool(trust_env_proxy)
        self._socket_tracker = threading.local()
        context = ssl._create_unverified_context() if insecure_ssl else ssl.create_default_context()
        handlers: List[urllib.request.BaseHandler] = [
            NoRedirectHandler(),
            _TrackedHTTPHandler(self._socket_tracker),
            _TrackedHTTPSHandler(context=context, tracker=self._socket_tracker),
        ]
        if not self.trust_env_proxy:
            # Never forward configured credentials to ambient HTTP(S)_PROXY unless opted in.
            handlers.insert(0, urllib.request.ProxyHandler({}))
        self.opener = urllib.request.build_opener(*handlers)
        self._rate_lock = threading.Lock()
        self._next_request_at = 0.0

    def throttle(self) -> None:
        # Honor a rate-limit pause even when no per-request delay is configured.
        with self._rate_lock:
            wait_for = self._next_request_at - time.monotonic()
            if wait_for > 0:
                time.sleep(wait_for)
            if self.request_delay > 0:
                self._next_request_at = time.monotonic() + self.request_delay

    def defer(self, seconds: float) -> None:
        """Pause every worker: a rate limit applies to this client, not one request."""
        with self._rate_lock:
            self._next_request_at = max(self._next_request_at, time.monotonic() + seconds)

    @staticmethod
    def retry_after_seconds(headers: Mapping[str, str]) -> Optional[float]:
        """Parse Retry-After as delay-seconds or an HTTP date (RFC 9110 section 10.2.3)."""
        value = next((str(item) for name, item in headers.items() if str(name).lower() == "retry-after"), None)
        if value is None:
            return None
        value = value.strip()
        if re.fullmatch(r"[0-9]+", value):
            return float(int(value)) if len(value) <= 12 else float("inf")
        try:
            when = parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError):
            return None
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())

    def rate_limit_wait(self, method: str, result: HTTPResult, attempt: int) -> Optional[float]:
        """Return how long to wait before retrying, or None to keep this response."""
        if (str(method).upper() not in self.RETRYABLE_METHODS or result.error is not None
                or result.status not in (429, 503)):
            return None
        retry_after = self.retry_after_seconds(result.headers)
        if result.status == 503 and retry_after is None:
            return None  # Only an explicit Retry-After marks a 503 as temporary.
        wait = retry_after if retry_after is not None else self.RATE_LIMIT_BACKOFF * (2 ** attempt)
        wait = max(wait, self.request_delay)
        return wait if wait <= self.MAX_RETRY_WAIT else None

    @property
    def base_url(self) -> str:
        """The operator's target base URL whose own path the base policy does not read as data."""
        return self._base_url

    def read_policy_decision(self, method: str, url: str) -> Optional[Dict[str, str]]:
        """The path-policy refusal for this request (reason, signal, layer), or None.

        The base policy decides first and always; ``request_guard`` is then
        asked only to add a refusal. A decision that cannot be made (an
        exception) or that is malformed (see RequestGuard) refuses the request.
        This method never raises.
        """
        if self._base_path_risk is not None:
            return refusal_decision(self._base_path_risk, LAYER_BASE)
        try:
            base = concrete_request_risk(method, url, self._base_url, read_clearances=self._read_clearances)
        except Exception:
            return refusal_decision(None, LAYER_BASE)
        if base is not None:
            return refusal_decision(base, LAYER_BASE)
        read_guard = self._read_guard
        if read_guard is not None:
            try:
                read = None if canonical_http_method(method) not in ("GET", "HEAD") else read_guard(method, url)
            except Exception:
                return refusal_decision(None, LAYER_GUARD)
            if read is not None:
                return refusal_decision(read, LAYER_GUARD)
        post_guard = self._post_guard
        if post_guard is not None:
            try:
                declared = None if canonical_http_method(method) != "POST" else post_guard(method, url)
            except Exception:
                return refusal_decision(None, LAYER_GUARD)
            if declared is not None:
                return refusal_decision(declared, LAYER_GUARD)
        guard = self.request_guard
        if guard is None:
            return None
        try:
            decision = guard(method, url)
        except Exception:
            return refusal_decision(None, LAYER_GUARD)
        return None if decision is None else refusal_decision(decision, LAYER_GUARD)

    def read_policy_refusal(self, method: str, url: str) -> Optional[str]:
        """Why this request must not leave the transport under the path policy, or None; never raises."""
        decision = self.read_policy_decision(method, url)
        return None if decision is None else decision["safety_reason"]

    def request_decision(self, request: urllib.request.Request,
                         write_authorization: Optional[WriteAuthorization] = None) -> Optional[Dict[str, str]]:
        """The whole decision for ``request`` exactly as urllib will send it, or None.

        Every rule reads the sent object: the method ``get_method()`` returns,
        ``full_url`` after urllib unwrapped and stripped the URL, the headers
        as urllib holds them (one value per case-insensitive name) and the JSON
        body decoded from the encoded bytes, so a tuple is checked as the array
        it becomes. The request rules run first (a GET or HEAD body is refused
        before it is decoded), then the write authorization, then the path
        policy. A check that cannot run refuses the request; this method never
        raises. It does not use up ``write_authorization``; ``send`` does.
        """
        try:
            method = request.get_method()
            url = request.full_url
            data = request.data
            headers = dict(request.header_items())
            if data is not None and not isinstance(data, (bytes, bytearray)):
                raise TypeError("the request body must be encoded bytes")
            try:
                bodyless = canonical_http_method(method) in _BODYLESS_METHODS
            except InvalidHttpMethod:
                bodyless = False  # request_refusal_risk refuses the method itself
            if data is not None and bodyless:
                risk: Optional[Dict[str, str]] = read_body_risk()
            else:
                body = None if data is None else json.loads(data)
                risk = request_refusal_risk(method, url, headers, body)
        except Exception:
            return refusal_decision(None, LAYER_REQUEST)
        if risk is not None:
            return refusal_decision(risk, LAYER_REQUEST)
        write = write_authorization_risk(method, url, write_authorization)
        if write is not None:
            return refusal_decision(write, LAYER_BASE)
        return self.read_policy_decision(method, url)

    def read_limited(self, response) -> Tuple[str, bool]:  # noqa: ANN001
        raw = response.read(self.max_response_bytes + 1)
        truncated = len(raw) > self.max_response_bytes
        raw = raw[: self.max_response_bytes]
        charset = response.headers.get_content_charset() or "utf-8"
        return raw.decode(charset, errors="replace"), truncated

    def send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        data: Optional[Any] = None,
        content_type: str = "application/json",
        *,
        on_attempt: Callable[[], None] = _nothing,
        on_response: Callable[[], None] = _nothing,
        write_authorization: Optional[WriteAuthorization] = None,
    ) -> HTTPResult:
        """Send one request without throttling; the caller calls ``throttle`` first.

        ``on_attempt`` runs just before the request leaves, ``on_response`` once a
        response (including an HTTP error status) has arrived. The method is
        sent in its canonical spelling, the one every check uses; a method that
        is not a single valid token, or a request that ``request_decision``
        rejects, is returned as a failed result before either callback runs: no
        connection is opened and nothing is counted as attempted. A method other
        than GET, HEAD and POST is sent only with a ``write_authorization`` for
        exactly that method and URL, which the request then uses up. A refused
        result carries the structured decision in ``HTTPResult.refusal``; a
        result with an error and no ``refusal`` is a transport failure.
        """
        try:
            try:
                method = canonical_http_method(method)
            except InvalidHttpMethod:
                return _refused(refusal_decision(invalid_method_risk(), LAYER_BASE))
            request_headers = {
                "accept": "application/json",
                "user-agent": f"GrantTrace/{__version__}",
                **headers,
            }
            encoded_data = None
            if data is not None:
                request_headers["content-type"] = content_type
                encoded_data = json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
            request = urllib.request.Request(url, data=encoded_data, method=method, headers=request_headers)
            # One decision on the object urllib sends; it never raises and refuses what it cannot check.
            refusal = self.request_decision(request, write_authorization)
            if refusal is not None:
                return _refused(refusal)
            if write_authorization is not None and not write_authorization.use(request.get_method(),
                                                                                request.full_url):
                # Another request used this authorization after the decision above.
                return _refused(refusal_decision(write_authorization_risk(method, url, None), LAYER_BASE))
            on_attempt()
            request_sockets: List[socket.socket] = []
            self._socket_tracker.sockets = request_sockets
            deadline_expired = threading.Event()
            response: Any = None

            def _abort_at_deadline() -> None:
                deadline_expired.set()
                for sock in [*request_sockets, _response_socket(response)]:
                    _abort_socket(sock)

            watchdog = threading.Timer(max(0.0, float(self.request_timeout)), _abort_at_deadline)
            watchdog.daemon = True
            watchdog.start()
            try:
                try:
                    response = self.opener.open(request, timeout=self.request_timeout)
                except urllib.error.HTTPError as exc:
                    response = exc
                resp_sock = _response_socket(response)
                if resp_sock is not None and resp_sock not in request_sockets:
                    request_sockets.append(resp_sock)
                if deadline_expired.is_set():
                    _abort_socket(resp_sock)
                    raise TimeoutError(f"Request exceeded wall-clock timeout ({self.request_timeout}s)")
                with response:
                    on_response()
                    body, truncated = self.read_limited(response)
                    if deadline_expired.is_set():
                        raise TimeoutError(f"Request exceeded wall-clock timeout ({self.request_timeout}s)")
                    return HTTPResult(
                        status=response.status, body=body, truncated=truncated,
                        headers={str(k): str(v) for k, v in response.headers.items()},
                    )
            finally:
                watchdog.cancel()
                self._socket_tracker.sockets = None
        except Exception as exc:
            if "deadline_expired" in locals() and deadline_expired.is_set() and not isinstance(exc, TimeoutError):
                return HTTPResult(
                    status=0, body="",
                    error=f"TimeoutError: Request exceeded wall-clock timeout ({self.request_timeout}s)",
                )
            # Includes malformed encodings and truncated/chunked transport reads.
            # A PATCH may already have committed; the transaction owns recovery.
            return HTTPResult(status=0, body="", error=f"{type(exc).__name__}: {exc}")
