"""Conservative local checks for read-path ambiguity and mutation semantics.

These rules cannot prove that an operation is side-effect free. They identify
command-like paths/operation identifiers and affirmative mutation descriptions;
an undocumented server-side effect still requires operator review.

POST is not read-only by HTTP semantics. A POST is considered only after the
operator declares ``read_only: true``; the declaration is then checked against
a wider mutation vocabulary and must be corroborated by an explicit read action
(search, query, lookup...) in the path, operationId or summary. A heuristic
match never proves a POST is safe; it only refuses ones that are not plausibly
read-only.

A read action does not make a compound name read-only: getOrCreate,
findOrInsert, fetchOrGenerate, getAndSet or computeIfAbsent write when the
resource is missing. Such compounds are refused for GET, HEAD and POST alike,
in camelCase, snake_case, kebab-case and dotted spellings, as is prose that
creates the resource when it is missing ("If the cart does not exist, a new
one is created"). A declared read-only POST body that itself asks for a write
(a GraphQL mutation, an upsert or create flag, a write action, mode or method
override, a disabled dry run) is refused by configuration validation before
any request, and the same switches in a request's query string are refused
for every request (read_path_risk).
"""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from functools import lru_cache
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Pattern, Tuple
from urllib.parse import parse_qsl, unquote, urlsplit


def is_loopback_target(url: str) -> bool:
    """Return True only when a target URL unambiguously names this machine.

    Accepted hosts are the exact name ``localhost`` and IP literals in a
    loopback range (127.0.0.0/8, ::1 and IPv4-mapped loopback). Everything else
    counts as remote, including look-alike names (``localhost.example.com``,
    ``127.0.0.1.nip.io``), a trailing-dot ``localhost.``, shortened, integer or
    non-ASCII IPv4 spellings, IPv6 zone indexes, user information, and any URL
    with whitespace, control characters or backslashes that parsers may read
    differently. A wrong "remote" answer only makes the caller stricter.
    """
    if not isinstance(url, str) or any(ord(character) <= 32 or ord(character) == 127 for character in url):
        return False
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
        _ = parts.port  # an invalid port raises ValueError here
    except ValueError:
        return False
    if (parts.scheme not in {"http", "https"} or not hostname or not hostname.isascii()
            or "\\" in parts.netloc or "%" in hostname
            or parts.username is not None or parts.password is not None):
        return False
    if hostname == "localhost":
        return True
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped.is_loopback
    return address.is_loopback


_PATH_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\\]")
_BAD_PATH_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_PATH_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
_ENCODED_SLASH_EDGE = re.compile(r"(?:^|/)%2f|%2f(?:/|$)", re.IGNORECASE)
# An encoded slash or backslash anywhere in a POST path: whether the router or the handler owns the
# request depends on when it decodes, so a declared read-only POST cannot be matched to it.
_ENCODED_SEPARATOR = re.compile(r"%(?:2f|5c)", re.IGNORECASE)
_INVALID_METHOD_REASON = ("Read-only safety policy blocked a request whose HTTP method is not a single valid "
                          "method token; no request was sent")
# RFC 9110 section 5.6.2: method = token; tchar is ASCII only.
_METHOD_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
READ_METHODS = frozenset({"GET", "HEAD"})
# GET and HEAD, plus POST, which the auditor sends only to operator-declared read-only operations.
CHECKED_METHODS = READ_METHODS | {"POST"}


class InvalidHttpMethod(ValueError):
    """An HTTP method that is not exactly one RFC 9110 method token."""


def canonical_http_method(method: Any) -> str:
    """Return the one spelling of ``method`` that is both checked and sent.

    The method must be a ``str`` that is exactly one RFC 9110 token: no
    surrounding or interior whitespace, control, separator or non-ASCII
    character. Its upper-case form is canonical; the safety checks decide on
    it and the transport sends it, so the server receives the method that was
    checked. Anything else raises InvalidHttpMethod: "GET " is not GET, it is
    a spelling that a server splitting the request line on whitespace would
    route as GET while a check comparing names would not. Callers refuse the
    request instead of guessing.
    """
    if not isinstance(method, str) or not _METHOD_TOKEN.fullmatch(method):
        raise InvalidHttpMethod("HTTP method must be a single RFC 9110 method token")
    return method.upper()


def invalid_method_risk() -> Dict[str, str]:
    """The refusal for a request whose method is not a single valid method token."""
    return {"safety_reason": _INVALID_METHOD_REASON, "safety_signal": "method"}


# Characters a reader, a proxy or an NFKC-normalizing router may take for a path separator or a dot
# that NFKC itself leaves alone: division slash, fraction slash, big solidus, box-drawing diagonal,
# set minus, reverse solidus operator and small reverse solidus.
_SEPARATOR_LOOKALIKES = frozenset("∕⁄⧸╱∖⧵﹨․")
_ROUTING_CHARACTERS = "/\\?#;%"


def _normalization_reroutes(decoded: str) -> bool:
    """True when NFKC normalization, or a separator look-alike, changes how ``decoded`` would be routed.

    A server or proxy that normalizes Unicode (NFKC) would see /api/users/../admin in
    /api/users/．．/admin, a new segment in x／y, a query in x？q; a look-alike such as the division
    slash reads as a separator. Letters that NFKC only reshapes (fullwidth, accents) change nothing
    here and are read as words by the vocabulary rules.
    """
    if decoded.isascii():
        return False
    if any(char in _SEPARATOR_LOOKALIKES for char in decoded):
        return True
    normalized = unicodedata.normalize("NFKC", decoded)
    if normalized == decoded:
        return False
    if any(normalized.count(char) != decoded.count(char) for char in _ROUTING_CHARACTERS):
        return True
    if any(char in _SEPARATOR_LOOKALIKES for char in normalized):
        return True
    return any(part.split(";", 1)[0] in {".", ".."} for part in normalized.split("/"))


def _normalized_query_risk(url: str) -> Optional[Dict[str, str]]:
    """The write-switch check of the query string as an NFKC-normalizing server reads it (upsert＝true)."""
    query = urlsplit(url).query
    if not query or query.isascii():
        return None
    normalized = unicodedata.normalize("NFKC", query)
    if normalized == query:
        return None
    return query_write_risk("http://normalized.invalid/?" + normalized)


def read_path_risk(url: str) -> Optional[Dict[str, str]]:
    """Reject routing ambiguity, or a query string that asks for a write, without rewriting a concrete read URL.

    Ordinary interior encoded slashes and query data remain usable. Nested
    escapes are rejected after one decode instead of guessing a proxy's decode
    depth. Inspect controls before urlsplit can silently remove them. Every
    request the auditor sends passes through here, so a write switch in the
    query string (?upsert=true, ?_method=DELETE), whether from a specification
    default or a configured value, is refused for GET and read-only POST alike.
    """
    prefix = url.split("?", 1)[0].split("#", 1)[0]
    ambiguous = bool(_PATH_CONTROL.search(prefix))
    path = urlsplit(url).path or "/"
    if _BAD_PATH_ESCAPE.search(path) or _ENCODED_SLASH_EDGE.search(path):
        ambiguous = True
    try:
        decoded = unquote(path, errors="strict")
    except UnicodeDecodeError:
        ambiguous = True
    else:
        if (_PATH_ESCAPE.search(decoded) or _PATH_CONTROL.search(decoded)
                or "//" in decoded
                or any(part.split(";", 1)[0] in {".", ".."} for part in decoded.split("/"))
                or _normalization_reroutes(decoded)):
            ambiguous = True
    if not ambiguous:
        return query_write_risk(url) or _normalized_query_risk(url)
    return {
        "safety_reason": "Read-only safety policy blocked an ambiguous request path; no request was sent",
        "safety_signal": "path_ambiguity",
    }


_ACTIONS = (
    "create", "update", "delete", "remove", "assign", "convert", "send",
    "submit", "upload", "reset", "revoke", "approve", "reject", "activate",
    "deactivate", "enable", "disable", "execute", "trigger", "start", "stop",
    "cancel", "purchase", "pay", "transfer", "withdraw", "deposit", "write",
    "save", "insert", "modify", "publish", "unpublish", "enqueue", "dispatch",
    "generate", "import", "restore", "terminate", "invalidate", "schedule",
)
# Extra verbs that only apply to an operator-declared read-only POST. They
# exclude words whose plural is a common resource name (orders, comments,
# reports, links...), so a path such as /orders/search is not refused.
_POST_ACTIONS = _ACTIONS + (
    "add", "register", "edit", "change", "replace", "patch", "grant", "invite", "sign",
    "apply", "accept", "decline", "unarchive", "unlock", "rename", "move", "clone", "merge",
    "sync", "refresh", "rotate", "checkout", "subscribe", "unsubscribe", "follow", "unfollow",
    "attach", "detach", "unlink", "refund", "confirm", "login", "logout", "signin", "signout",
    "signup", "authenticate", "verify", "redeem", "renew", "extend", "retry", "resend",
    "notify", "increment", "decrement", "toggle", "upsert", "append", "purge", "clear",
    "destroy", "drop", "kill", "ban", "unban", "unblock", "mute", "unmute", "unshare",
    "initialize", "initialise", "init", "instantiate", "allocate", "persist",
)
# A read-only POST must name one of these actions: the declaration alone is not
# accepted as evidence that a command-like POST has no side effects.
_POST_READ_INTENTS = (
    "search", "msearch", "query", "lookup", "find", "get", "mget", "list", "fetch", "retrieve",
    "read", "view", "show", "describe", "count", "filter", "browse", "inspect", "preview",
    "check", "validate", "calculate", "compute", "estimate",
)
# Identifiers (operationId, path segments) of a declared read-only POST that
# start with these name a write. Base forms only: ensureCart, provisionTenant,
# delUser, rmFile, updProfile, mkDir.
_POST_IDENTIFIER_ACTIONS = (
    "ensure", "provision", "spawn", "materialize", "materialise", "crt", "del", "rm", "upd", "mk",
)
# Verbs that turn a compound identifier into a conditional or follow-up write
# after "or", "and", "else", "then", "also" or "otherwise", wherever they occur:
# getOrCreate, findOrInsert, fetchOrGenerate, getOrInitialize, getUserAndRegister.
# Base forms only; these are rarely resource nouns in an identifier.
_COMPOUND_WRITE_VERBS = (
    "create", "crt", "insert", "ins", "upsert", "add", "save", "register", "update", "upd",
    "generate", "gen", "init", "initialize", "initialise", "instantiate", "provision", "allocate",
    "persist", "spawn", "materialize", "materialise", "ensure", "mk", "overwrite",
    # Queue and lease verbs that are not resource nouns: getNextAndDequeue,
    # fetchMessagesAndAck, listJobsAndAcknowledge, pollAndConsume.
    "dequeue", "consume", "ack", "acknowledge", "acquire",
)
# These are also nouns or adjectives ("getProductOrStore", "getUsedOrNew",
# "getCardOrSet"), so they count only directly after a read action:
# getOrSet, getAndSet, getOrPut, findAndLock, findAndClaim, findOrNew, getAndDelete,
# compareAndSet, compareAndSwap.
_ADJACENT_WRITE_VERBS = (
    "set", "put", "store", "lock", "claim", "reserve", "mint", "new", "make",
    "delete", "del", "remove", "rm", "replace", "write", "swap",
    # getOrRefreshToken, fetchOrRenewToken, getOrRotateKey; "access or refresh token" is a noun.
    "refresh", "renew", "rotate",
    # searchAndArchive, getAndMarkRead, getAndTouch. "Export" is not here: an
    # export endpoint usually downloads data ("View or export a report").
    "archive", "pop", "mark", "touch", "bump",
)
_COMPOUND_READ_ACTIONS = _POST_READ_INTENTS + ("first", "load", "compare")
# A modifier between the conjunction and the write: getOrAutoCreate,
# findOrLazyInit, getOrMaybeCreate, findOrForceInsert.
_COMPOUND_MODIFIERS = ("auto", "lazy", "lazily", "maybe", "optionally", "implicitly", "silently",
                       "conditionally", "atomically", "force", "just", "then", "else", "also")
# Prose uses these as nouns or adjectives too often ("View or mark the read
# state"); abbreviations do not occur in prose.
_PROSE_EXCLUDED_VERBS = frozenset({"new", "make", "mark", "touch", "pop", "bump",
                                   "crt", "ins", "upd", "gen", "mk", "del", "rm"})
# Objects or conditions that mark a coordinated verb in prose as the operation's
# own action: "returns the cart, or creates one if none exists".
_PROSE_OBJECTS = ("a", "an", "the", "it", "one", "them", "new", "this", "that", "these", "those",
                  "if", "when", "unless", "whenever")
# English determiners and object pronouns (a closed word class): after an adverb-led verb they
# mark a clause with its own object, "Permanently deletes the job", not a noun phrase.
_CLAUSE_DETERMINERS = ("a", "an", "the", "this", "that", "these", "those", "all", "any", "each", "every",
                       "some", "both", "its", "their", "your", "our", "his", "her", "my", "it", "them", "one")


# Side effects that a documented GET or HEAD can trigger, beyond the generic _ACTIONS: payment
# reversals, cache and data clearing, session and subscription ends, confirmation links, and
# administrative and lifecycle actions. These words are also resource nouns ("/refunds", "/bans",
# "/retries", "/unlocks") or states ("/jobs/running"), so in identifiers and paths only the base
# form names the action for GET and HEAD (/payments/{id}/refund, purgeCache); a following noun can
# make a noun compound (see _NOUN_FOLLOWERS). In prose they name the operation's own action only in
# an imperative or third-person clause with an object. A declared read-only POST refuses them as
# well. Base forms only.
_CORE_SIDE_EFFECT_ACTIONS = (
    "refund", "charge", "payout", "redeem", "renew", "purge", "clear", "drop", "destroy", "logout", "logoff", "signout", "signoff",
    "unsubscribe", "confirm", "verify", "resend", "retry", "kill", "ban", "unban", "unblock", "unlock",
    "rotate", "accept", "decline", "impersonate", "truncate", "flush", "wipe", "run", "rerun", "reboot",
    "restart", "shutdown", "abort", "unarchive", "unlink", "unregister", "deregister",
    "ensure", "provision", "spawn", "materialize", "materialise",
    # Lifecycle, moderation and processing actions outside the POST vocabulary. Not here because they
    # are also common read nouns in APIs: leave (balances), resume (a CV), close (a closing price),
    # open (opening hours, open orders), end (end users), reverse (reverse geocoding), complete
    # ("Complete list of ..."). They are action homographs (_HOMOGRAPH_ACTION_OBJECTS).
    "archive", "block", "endsession", "pause", "suspend", "deploy", "rollback", "teardown", "capture", "void",
    "dismiss", "acknowledge", "vote", "join", "like", "ack", "expire", "lock", "claim", "consume", "dequeue",
    "regenerate", "reindex", "rebuild", "recalculate", "reprocess", "replay", "resubmit", "redeliver", "release",
    "promote", "demote", "kick", "evict", "quarantine", "erase", "nuke", "obliterate", "chargeback", "settle",
    "fulfill", "fulfil", "ship", "reopen", "finish", "halt", "freeze", "unfreeze", "migrate", "escalate",
    "silence", "drain", "cordon", "uncordon", "exec", "broadcast", "upvote", "downvote", "copy", "fork",
    "poweroff",
)
# One vocabulary: GET and HEAD read the base form of every word a declared read-only POST refuses
# (add, register, subscribe, sync, toggle...), so the two methods differ only where POST is
# stricter (every form, not only the base form). _ACTIONS itself keeps every form for every method.
_SIDE_EFFECT_ACTIONS = _CORE_SIDE_EFFECT_ACTIONS + tuple(
    verb for verb in _POST_ACTIONS if verb not in _ACTIONS and verb not in _CORE_SIDE_EFFECT_ACTIONS)
# Two-word spellings of the same actions: log-out, log_out, logOut, sign-out, shutDown, sign-in.
_SIDE_EFFECT_PHRASES = {"log out": "logs out", "log off": "logs off", "sign out": "signs out",
                        "sign off": "signs off", "shut down": "shuts down", "log in": "logs in",
                        "sign in": "signs in", "sign up": "signs up", "end session": "ends session",
                        "roll back": "rolls back", "tear down": "tears down", "opt out": "opts out",
                        "opt in": "opts in", "power off": "powers off", "kick out": "kicks out",
                        "check in": "checks in", "check out": "checks out", "mark read": "marks read",
                        "mark unread": "marks unread", "mark as read": "marks as read",
                        "mark as unread": "marks as unread", "mark all read": "marks all read",
                        "mark all as read": "marks all as read"}
# Verbs whose -ing form doubles the final consonant (running, banning, dropping, shutting).
_DOUBLED_FINAL = frozenset({"reset", "submit", "stop", "transfer", "drop", "ban", "unban", "run", "rerun", "shut",
                            "cancel"})
# A side-effect word followed by one of these in a GET/HEAD identifier or summary is a noun
# compound that names data about the action: refund-status, runDetails, "Retry policy",
# sync-status, merge_requests, logout-url, archive.zip. "token" is not here: "refresh tokens" is
# also an imperative.
_NOUN_FOLLOWERS = (
    "status", "statuses", "state", "states", "detail", "details", "info", "information", "summary", "summaries",
    "count", "counts", "id", "ids", "metadata", "policy", "policies", "reason", "reasons", "type", "types",
    "amount", "amounts", "eligibility", "date", "dates", "time", "times", "window", "windows", "rule", "rules",
    "config", "configuration", "options", "limit", "limits", "quota", "quotas", "attempt", "attempts",
    "url", "urls", "uri", "link", "links", "code", "codes", "key", "keys", "request", "requests", "session",
    "sessions", "event", "events", "metric", "metrics", "stat", "stats", "statistics", "requirement",
    "requirements", "artifact", "artifacts", "breakdown", "breakdowns", "setting", "settings", "feed", "feeds",
    "note", "notes", "version", "versions", "level", "levels", "rate", "rates", "interval", "intervals",
    "method", "methods", "point", "points", "value", "values", "number", "numbers", "height", "hash", "hashes",
    "size", "sizes", "mode", "modes", "schedule", "schedules", "template", "templates", "preview", "previews",
    "zip", "tar", "gz", "tgz", "bz2", "xz",
)
# Nouns for stored records. After a word that is also a common noun they make a noun compound
# (run-history, login-history, ban-list, change-log); after a verb that takes records as its
# object they are that object (archive-logs, merge-records), and never after a clearing verb.
_RECORD_FOLLOWERS = ("history", "histories", "list", "lists", "log", "logs", "record", "records", "result",
                     "results")
# Base forms that are also common nouns in API names.
_NOUN_HOMOGRAPHS = frozenset({
    "refund", "run", "rerun", "ban", "retry", "restart", "reboot", "shutdown", "kill", "decline", "unlock",
    "logout", "logoff", "signout", "login", "signin", "signup", "abort", "spawn", "block", "change", "edit",
    "patch", "checkout", "invite", "clone", "add", "grant", "register", "toggle", "increment", "decrement",
    "deploy", "vote", "rollback", "teardown", "follow", "capture", "refresh", "archive", "sync", "merge", "move",
    "like", "lock", "claim", "replay", "release", "quarantine", "chargeback", "ship", "freeze", "copy", "fork",
    "silence", "charge", "payout",
})
# Noun homographs that also take records as their object: archive-logs, sync-records and
# merge-records are actions, archive-status and merge_requests are noun compounds.
_RECORD_OBJECT_ACTIONS = frozenset({"archive", "sync", "merge", "move"})
# Verbs whose object is stored data or state: no following noun makes a compound, so "Clear state",
# "Clear history", purge-logs and rotate-logs are actions.
_CLEARING_ACTIONS = frozenset({"clear", "purge", "flush", "wipe", "truncate", "destroy", "drop", "rotate", "erase",
                               "nuke", "obliterate"})
# Verbs whose object is a session: they end, pause, extend or take over one. After them "session"
# and "sessions" are that object, not a noun compound (logout-session, kill-sessions,
# refreshSession, /auth/log-out-session); checkout-sessions and login-sessions remain compounds.
_SESSION_OBJECT_ACTIONS = frozenset({
    "logout", "logoff", "signout", "signoff", "log out", "log off", "sign out", "sign off", "kill", "expire",
    "kick", "kick out", "evict", "suspend", "pause", "lock", "unlock", "extend", "renew", "refresh",
    "impersonate",
})
_SESSION_NOUNS = frozenset({"session", "sessions"})
# Two-word noun compounds that begin with a vocabulary word: follow-ups, add-ons.
_WORD_FOLLOWERS = {"follow": ("up", "ups"), "add": ("on", "ons")}


def _third_person_form(verb: str) -> str:
    if len(verb) > 1 and verb.endswith("y") and verb[-2] not in "aeiou":
        return verb[:-1] + "ies"  # modify -> modifies, verify -> verifies, retry -> retries
    return verb + ("es" if verb.endswith(("s", "x", "z", "ch", "sh", "o")) else "s")


def _word_forms(verbs: tuple[str, ...]) -> set[str]:
    forms = set(verbs)
    for verb in verbs:
        # The historical "+s" spelling (modifys) is kept so no earlier match is lost.
        forms.add(verb + ("es" if verb.endswith(("s", "x", "z", "ch", "sh", "o")) else "s"))
        forms.add(_third_person_form(verb))
        forms.add((verb[:-1] if verb.endswith("e") else verb) + "ing")
        if verb in _DOUBLED_FINAL:
            forms.add(verb + verb[-1] + "ing")
    return forms


def _alternation(forms: set[str]) -> str:
    return r"(?:" + "|".join(sorted(forms, key=lambda word: (-len(word), word))) + r")\b"


def _third_person(verbs: tuple[str, ...]) -> set[str]:
    return {_third_person_form(verb) for verb in verbs}


_SIDE_EFFECT_BASE = frozenset(_SIDE_EFFECT_ACTIONS) | frozenset(_SIDE_EFFECT_PHRASES)
# "payout" is a verb in identifiers and paths (payoutAccount, /accounts/{id}/payout); in prose the verb
# is "pay out" (already an action through "pay"), and "payouts" is the plural noun ("Returns a list of
# payouts sent to bank accounts or payouts that Stripe sent to you"), so it has no prose third person.
_PROSE_NOUN_ONLY = frozenset({"payout"})
_SIDE_EFFECT_THIRD = (frozenset(_third_person(tuple(verb for verb in _SIDE_EFFECT_ACTIONS
                                                    if verb not in _PROSE_NOUN_ONLY)))
                      | frozenset(_SIDE_EFFECT_PHRASES.values()))
_SIDE_EFFECT_ING = frozenset(
    {(verb[:-1] if verb.endswith("e") else verb) + "ing" for verb in _SIDE_EFFECT_ACTIONS}
    | {verb + verb[-1] + "ing" for verb in _SIDE_EFFECT_ACTIONS if verb in _DOUBLED_FINAL}
    | {"logging out", "logging off", "signing out", "signing off", "shutting down", "logging in", "signing in",
       "signing up", "ending session", "rolling back", "tearing down", "opting out", "opting in", "powering off",
       "kicking out", "checking in", "checking out"}
)
_NOUN_FOLLOWER_SET = frozenset(_NOUN_FOLLOWERS)
_RECORD_FOLLOWER_SET = frozenset(_RECORD_FOLLOWERS)


def _followers_of(base: str) -> frozenset:
    """The words that make ``base`` (a side-effect base form) the first part of a GET/HEAD noun compound."""
    if base in _CLEARING_ACTIONS:
        return frozenset()
    followers = _NOUN_FOLLOWER_SET | frozenset(_WORD_FOLLOWERS.get(base, ()))
    if base in _NOUN_HOMOGRAPHS and base not in _RECORD_OBJECT_ACTIONS:
        followers |= _RECORD_FOLLOWER_SET
    if base in _SESSION_OBJECT_ACTIONS:
        followers -= _SESSION_NOUNS
    return followers


def _noun_aware_base() -> str:
    """The side-effect base forms for GET and HEAD, each followed by what may not follow it as an action."""
    groups: Dict[frozenset, set] = {}
    for base in _SIDE_EFFECT_BASE:
        groups.setdefault(_followers_of(base), set()).add(base)
    parts = []
    for followers, bases in sorted(groups.items(), key=lambda item: sorted(item[1])):
        part = _alternation(bases)
        if followers:
            part += r"(?!\s+" + _alternation(set(followers)) + r")"
        parts.append(part)
    return r"(?:" + "|".join(parts) + r")"


_GET_SIDE_BASE = _noun_aware_base()
# Every base form an action piece can end with (session-logout, cache-purge, user_delete).
_TRAILING_ACTIONS = frozenset(_ACTIONS) | frozenset(_POST_ACTIONS) | frozenset(_SIDE_EFFECT_ACTIONS)
_TRAILING_PHRASES = frozenset(_SIDE_EFFECT_PHRASES)
# Noun homographs that read as the head noun at the end of a compound (iOSRelease, price-change,
# security-patch, user-block): an entity or an event, not the operation's action. The others stay
# actions there (session-logout, server-shutdown, payment-refund, jobs_run, token-refresh).
_TRAILING_NOUNS = frozenset({
    "release", "change", "edit", "patch", "move", "block", "claim", "lock", "ship", "vote", "like", "capture",
    "archive", "replay", "chargeback", "quarantine", "freeze", "decline", "spawn", "invite", "grant", "toggle",
    "increment", "decrement", "register", "follow", "add", "clone", "merge", "deploy", "copy", "fork",
})
# Words before a trailing action word that make the piece a noun phrase or a read: dry-run,
# test-run, auto-update, last-update, getLogoutUrl, how-to-merge.
_TRAILING_BLOCKERS = frozenset({
    "dry", "test", "trial", "practice", "mock", "simulated", "simulation", "fake", "preview", "sample", "demo",
    "example", "auto", "self", "last", "latest", "next", "first", "previous", "prev", "recent", "current",
    "pending", "initial", "final", "default", "pre", "post",
    "to", "of", "for", "by", "with", "in", "on", "at", "the", "a", "an", "and", "or", "then", "also", "how",
    "what", "why", "when", "where", "which", "who", "my", "your", "our", "their", "its", "this", "that", "not",
    "no", "non", "is", "are", "was", "be", "can", "will", "may", "do", "does", "did", "return", "returns",
    "head", "options",  # HTTP read methods used as operationId prefixes (headObject)
}) | frozenset(_POST_READ_INTENTS)
_VERSION_WORD = re.compile(r"v?\d+")


def _trailing_action(words: str) -> bool:
    """True when a piece is one or two words followed by an action: session logout, cache purge, session log out."""
    parts = words.split()
    if not 2 <= len(parts) <= 4:
        return False
    if " ".join(parts[-2:]) in _TRAILING_PHRASES and len(parts) >= 3:
        head = parts[:-2]
    elif parts[-1] in _TRAILING_ACTIONS and parts[-1] not in _TRAILING_NOUNS:
        head = parts[:-1]
    else:
        return False
    return 1 <= len(head) <= 2 and not any(word in _TRAILING_BLOCKERS or _VERSION_WORD.fullmatch(word)
                                           for word in head)


def _plurals(*words: str) -> FrozenSet[str]:
    forms = set()
    for word in words:
        forms.add(word)
        if word.endswith("y") and word[-2:-1] not in ("a", "e", "i", "o", "u"):
            forms.add(word[:-1] + "ies")
        elif word.endswith(("s", "x", "z", "ch", "sh")):
            forms.add(word + "es")
        else:
            forms.add(word + "s")
    return frozenset(forms)


# Short verbs (R-2): a single-case word that is a vocabulary verb of four letters or fewer followed
# exactly by one of these objects is that verb and its object (payinvoice, runjob, dropall). A short
# verb followed by anything else begins an ordinary word (payload, runtime, address, stopwatch,
# runbook, dropdown, lockfile), so the objects are a closed list. "file", "token" and "load" are not
# objects here: lockfile, savepoint and payload are words.
_SHORT_OBJECTS = _plurals("job", "task", "invoice", "order", "payment", "user", "account", "cache", "build",
                          "workflow", "pipeline", "table", "database", "queue", "message", "member", "item",
                          "container", "server", "process", "worker", "node", "pod", "subscription") | frozenset(
    {"all", "everything", "now", "db", "dbs"})


def _short_compound(word: str, verbs: FrozenSet[str]) -> bool:
    """True when ``word`` (one word, one case) is a short verb of ``verbs`` run together with a listed object."""
    return any(word.startswith(verb) and word[len(verb):] in _SHORT_OBJECTS
               for verb in verbs if len(verb) <= 4 and " " not in verb)


# Actions inside a longer piece (R-3): after one of these modifiers, or before one of these objects, a
# vocabulary word in the middle of a piece of three or more words is the piece's action
# (bulk-delete-users, do-refund-now, user-delete-all). "token" is not an object here: a
# password-reset-tokens piece names tokens.
_ACTION_MODIFIERS = frozenset({"bulk", "mass", "batch", "do", "force", "forced", "perform", "hard", "instant",
                               "please"})
_MEDIAL_OBJECTS = _SHORT_OBJECTS - frozenset({"db", "dbs"}) | frozenset({"immediately", "everyone", "users"})
_MEDIAL_BLOCKERS = _TRAILING_BLOCKERS - _ACTION_MODIFIERS


def _medial_action(words: str) -> bool:
    """True when an action word inside a piece of three or more words is the piece's action."""
    parts = words.split()
    if len(parts) < 3 or parts[-1] in _NOUN_FOLLOWER_SET or parts[-1] in _RECORD_FOLLOWER_SET:
        return False  # session-logout-url, user-delete-requests, user-logout-history: data about the action
    for index in range(1, len(parts) - 1):
        word = parts[index]
        if word not in _TRAILING_ACTIONS or word in _TRAILING_NOUNS:
            continue
        if any(before in _MEDIAL_BLOCKERS or _VERSION_WORD.fullmatch(before) for before in parts[:index]):
            return False  # get-user-logout-url, pre-delete-hooks, last-update-time, test-run-results
        if parts[index - 1] in _ACTION_MODIFIERS or parts[index + 1] in _MEDIAL_OBJECTS:
            return True
    return False


# Action homographs (R-1): words that name a write when they are the action on a resource, and are
# common read nouns otherwise: /accounts/{id}/close, closeTicket and "Resolve an incident" write;
# closePrice, /tests/{id}/results, end-date, leave-requests and "Complete list of users" read.
# Each word lists the objects it acts on and the objects it reads (resolveHostname). They are not in
# the vocabulary: a plural (/posts) or a noun compound is a read. Where nothing but the word's
# position tells (the last piece of a path, or the piece before it), the operation is refused unless
# its metadata leads with a read action and names the word (_read_evidence).
_EVERY_OBJECT = frozenset({"all", "everything", "every"})
# "open" acts on a single object (openTicket, "Open the ticket", /tickets/{id}/open); with a plural it
# is the adjective (openTrades, openOrders, "Open tickets for the account"), so only singulars act.
_OPEN_ACTION_OBJECTS = frozenset({
    "account", "ticket", "issue", "incident", "case", "position", "order", "trade", "session", "connection",
    "thread", "conversation", "dispute", "channel", "room", "chat", "pr", "door", "gate", "lock", "valve", "tab",
    "batch", "period", "poll", "survey", "sprint", "milestone", "deal", "loan", "alert", "subscription", "window",
    "drawer", "shift", "file", "stream", "port", "box",
})
_HOMOGRAPH_ACTION_OBJECTS: Dict[str, FrozenSet[str]] = {
    "open": _OPEN_ACTION_OBJECTS,
    "close": _plurals("account", "ticket", "issue", "incident", "case", "position", "order", "session",
                      "connection", "thread", "conversation", "deal", "period", "loan", "alert", "poll", "survey",
                      "sprint", "milestone", "channel", "room", "chat", "pr", "dispute", "subscription", "tab",
                      "trade", "batch"),
    "resume": _plurals("subscription", "job", "task", "workflow", "pipeline", "upload", "service", "deployment",
                       "campaign", "process", "payout", "membership", "sync", "replication", "queue", "stream",
                       "billing", "account", "plan", "transfer", "consumer", "worker", "build", "run"),
    "resolve": _plurals("incident", "issue", "alert", "ticket", "conflict", "dispute", "case", "thread",
                        "comment", "problem", "error", "finding", "vulnerability", "discussion", "review"),
    "complete": _plurals("task", "order", "checkout", "payment", "job", "step", "todo", "assignment",
                         "onboarding", "registration", "transfer", "challenge", "upload", "milestone", "purchase",
                         "transaction", "setup", "signup", "enrollment", "enrolment", "action", "verification"),
    "reverse": _plurals("transaction", "payment", "charge", "transfer", "refund", "entry", "journal", "posting",
                        "authorization", "authorisation", "payout", "deposit", "withdrawal", "invoice", "adjustment"),
    "end": _plurals("session", "call", "meeting", "conversation", "trial", "subscription", "stream", "broadcast",
                    "poll", "auction", "sale", "game", "chat", "survey", "contract", "shift", "sprint", "event"),
    "leave": _plurals("group", "team", "channel", "room", "organization", "organisation", "org", "workspace",
                      "conversation", "chat", "meeting", "call", "queue", "server", "community", "project",
                      "guild", "lobby", "party", "space"),
    "test": _plurals("webhook", "hook", "connection", "notification", "email", "alert", "integration",
                     "delivery", "endpoint", "channel", "sms", "push", "trigger", "smtp", "connector", "destination"),
    "fire": _plurals("event", "webhook", "hook", "trigger", "alarm", "alert", "employee", "rule", "job", "action",
                     "notification", "callback"),
    "scale": _plurals("deployment", "app", "application", "service", "cluster", "group", "pool", "replica",
                      "replicaset", "statefulset", "instance", "worker", "node", "nodepool", "database", "dyno",
                      "formation") | frozenset({"up", "down", "out", "in", "to"}),
    "star": _plurals("repo", "repository", "gist", "project", "message", "item", "thread", "file", "conversation",
                     "email", "channel"),
    "post": _plurals("message", "comment", "tweet", "update", "reply", "note", "entry", "review", "story", "photo",
                     "job", "event", "announcement", "article", "status", "listing", "transaction", "invoice"),
}
_OPEN_PLURAL_OBJECTS: FrozenSet[str] = _plurals(*_OPEN_ACTION_OBJECTS) - _OPEN_ACTION_OBJECTS
_OPEN_READ_NOUNS: FrozenSet[str] = (
    _plurals("price", "hour", "time", "date", "interest", "status", "state", "count", "api", "id", "source",
             "graph", "rate", "value", "level", "market")
    | frozenset({"data", "banking"})
)
_HOMOGRAPH_READ_OBJECTS: Dict[str, FrozenSet[str]] = {
    "open": _OPEN_PLURAL_OBJECTS | _OPEN_READ_NOUNS,
    "close": _plurals("price", "time", "date", "value", "quote", "rate", "level", "auction"),
    "resume": _plurals("pdf", "file", "document", "text", "url", "link", "download", "profile", "template"),
    "resolve": _plurals("hostname", "host", "name", "domain", "address", "dns", "reference", "symbol", "url", "uri",
                        "identifier", "id", "alias", "did", "path", "dependency", "version", "location", "ip",
                        "handle", "record", "type", "schema", "entity", "variable", "token") | frozenset({"dns"}),
    "complete": _plurals("list", "name", "word", "query", "text", "suggestion", "path", "set", "profile", "view"),
    "reverse": _plurals("geocode", "geocoding", "lookup", "dns", "proxy", "image", "search", "chronological"),
    "end": _plurals("date", "time", "point", "user", "timestamp", "page", "cursor", "offset", "index"),
    "leave": _plurals("balance", "request", "policy", "type", "entitlement", "calendar", "accrual", "record"),
    "test": _plurals("result", "case", "run", "suite", "report", "user", "mode", "plan", "coverage", "account",
                     "environment", "data", "card", "number", "key", "fixture", "summary", "file"),
    "fire": _plurals("wall", "station", "department", "risk", "incident", "zone", "district"),
    "scale": _plurals("factor", "info", "unit", "value", "setting", "spec", "subresource"),
    "star": _plurals("count", "rating", "gazer", "chart", "history"),
    "post": _plurals("count", "title", "id", "body", "type", "date", "author", "view", "stat", "tag", "content",
                     "slug", "office", "code", "category", "metadata", "image", "thumbnail", "excerpt"),
}
_HOMOGRAPHS = frozenset(_HOMOGRAPH_ACTION_OBJECTS)
# Forms that name the word in read metadata: "Check if a gist is starred", "the closing price".
_HOMOGRAPH_MENTIONS: Dict[str, FrozenSet[str]] = {
    word: frozenset(_word_forms((word,)) | {word + "d" if word.endswith("e") else word + "ed",
                                             word + word[-1] + "ed", "left" if word == "leave" else word})
    for word in _HOMOGRAPHS
}
_HOMOGRAPH_THIRD = {_third_person_form(word): word for word in _HOMOGRAPHS}
# File-type words at the end of a piece are not the piece's object: close.json, resume.pdf.
_FORMAT_WORDS = frozenset({"json", "xml", "yaml", "yml", "csv", "html", "htm", "txt", "pdf", "md", "jsonl"})
# Words before a homograph that make the piece a noun phrase or a read (pre-close, get-post-comments).
_HOMOGRAPH_BLOCKERS = (_TRAILING_BLOCKERS - _HOMOGRAPHS) | frozenset({"is", "if", "has", "was", "can"})


def _homograph_reading(words: List[str]) -> Tuple[str, str]:
    """``("action" | "read" | "bare" | "", word)`` for an identifier or a path piece read as words.

    "action": a homograph with an object it acts on (close ticket, chat post message, closeaccount);
    "read": with an object it reads (resolve hostname, close price, test results); "bare": the
    homograph alone or at the end of a short piece (close, ticket close), which only its position in a
    path, or its metadata, can decide. A read action, a timing or test modifier, or a final metadata
    noun before or after it makes the piece a read (get post comments, pre-close, post comment count).
    """
    while len(words) > 1 and words[-1] in _FORMAT_WORDS:
        words = words[:-1]
    if len(words) == 1 and words[0] not in _HOMOGRAPHS:
        word = words[0]
        for homograph, objects in _HOMOGRAPH_ACTION_OBJECTS.items():
            if word.startswith(homograph) and word[len(homograph):] in objects | _EVERY_OBJECT:
                return "action", homograph  # closeaccount, resolveincident, postmessage
        return "", ""
    for index, word in enumerate(words):
        if word not in _HOMOGRAPHS:
            continue
        if any(before in _HOMOGRAPH_BLOCKERS or before in _READ_EVIDENCE_VERBS or _VERSION_WORD.fullmatch(before)
               for before in words[:index]):
            return "", word  # get post comments, pre-close, "100% complete"
        following = words[index + 1:]
        if not following:
            return ("bare", word) if len(words) <= 3 else ("", word)
        reads = _HOMOGRAPH_READ_OBJECTS[word] | _NOUN_FOLLOWER_SET | _RECORD_FOLLOWER_SET
        if len(following) > 1 and following[-1] in reads:
            return "", word  # post comment count, close price history: a noun compound
        if any(next_word in _HOMOGRAPH_ACTION_OBJECTS[word] or next_word in _EVERY_OBJECT
               for next_word in following[:3]):
            return "action", word
        if following[0] in _HOMOGRAPH_READ_OBJECTS[word]:
            return "read", word
        return "", word
    return "", ""


def _homograph_clause(words: List[str]) -> Tuple[str, str]:
    """The homograph reading of one prose clause: "Resolve an incident", "Permanently closes the account".

    An imperative or third-person homograph at the start (after at most two -ly adverbs) with a
    determiner names the operation's own action unless the noun is one it reads ("Resolve a hostname");
    without a determiner, only an object it acts on does ("Close ticket"; "Post comments" is a noun
    phrase). Anything else is not read as a homograph action.
    """
    index = 0
    while index < len(words) - 1 and index < 2 and len(words[index]) > 4 and words[index].endswith("ly"):
        index += 1
    if index >= len(words):
        return "", ""
    word = words[index]
    homograph = word if word in _HOMOGRAPHS else _HOMOGRAPH_THIRD.get(word, "")
    rest = words[index + 1:]
    if not homograph or not rest:
        return "", homograph
    action_objects = _HOMOGRAPH_ACTION_OBJECTS[homograph]
    read_objects = _HOMOGRAPH_READ_OBJECTS[homograph]
    # In prose, "open" is an adjective only as bare "Open <plural>" ("Open tickets for the account");
    # in the third person ("Opens all tickets", "Opens tickets"), after an -ly adverb, or before a
    # determiner ("Open all tickets", "Open the tickets"), it is a verb and acts on plurals too.
    if homograph == "open" and (word != homograph or index > 0
                                or rest[0] in _CLAUSE_DETERMINERS or rest[0] in _EVERY_OBJECT):
        action_objects = action_objects | _OPEN_PLURAL_OBJECTS
        read_objects = _OPEN_READ_NOUNS
    if rest[0] in _CLAUSE_DETERMINERS or rest[0] in _EVERY_OBJECT:
        nouns = rest[1:4] if rest[0] in _CLAUSE_DETERMINERS else rest[:3]
        if any(noun in action_objects for noun in nouns):
            return "action", homograph
        if nouns and nouns[0] in read_objects:
            return "read", homograph
        return "action", homograph
    if rest[0] in action_objects and homograph != "post":
        return "action", homograph
    if rest[0] in read_objects:
        return "read", homograph
    return "", homograph


def _homograph_piece_words(raw: str) -> List[str]:
    """A path piece or identifier as words for the homograph reading, with look-alike letters folded."""
    return _words(_visible(raw).translate(_CONFUSABLES)).split()


def _homograph_positions(segments: List[str]) -> FrozenSet[int]:
    """Indices of the last non-empty path segment and of the one before it: where a bare homograph acts."""
    filled = [index for index, segment in enumerate(segments) if segment]
    return frozenset(filled[-2:])


# A read action at the start of metadata, in any form: getRefund, "Check if a gist is starred",
# "Download a candidate's resume", "read scale of the specified Deployment".
_READ_EVIDENCE_VERBS = frozenset(_word_forms((
    "search", "query", "lookup", "find", "get", "list", "fetch", "retrieve", "read", "view", "show", "describe",
    "count", "browse", "inspect", "check", "download", "return", "watch")))
# The operationId the parser synthesizes for an operation without one (get_/refund/{id}) is no evidence.
_SYNTHESIZED_OPERATION_ID = re.compile(r"^[A-Za-z]+_/")
_PURE_PARAMETER = re.compile(r"\{[^{}/]+\}")


def _read_evidence(endpoint: Dict[str, Any], word: str, homograph: bool) -> bool:
    """True when the operationId or the summary's first clause leads with a read action and names ``word``.

    For a homograph, an operationId or summary that pairs the word with an object it reads
    (resolveHostname, "Resolve a hostname") is evidence as well. A synthesized operationId is not.
    """
    mentions = _HOMOGRAPH_MENTIONS[word] if homograph else frozenset(_word_forms((word,)) | {word})
    fields = []
    identifier = endpoint.get("operation_id", "")
    if isinstance(identifier, str) and identifier and not _SYNTHESIZED_OPERATION_ID.match(identifier):
        fields.append((_words(identifier).split(), False))
    summary = endpoint.get("summary", "")
    if isinstance(summary, str) and summary.strip():
        fields.append((_words(re.split(r"[.!?;\n]+", summary.strip(), maxsplit=1)[0]).split(), True))
    for words, prose in fields:
        if words and words[0] in _READ_EVIDENCE_VERBS and any(item in mentions for item in words[1:]):
            return True
        if homograph:
            reading = _homograph_clause(words) if prose else _homograph_reading(words)
            if reading == ("read", word) and words and words[0] == word:
                return True
    return False


@lru_cache(maxsize=64)
def _compiled_clearances(templates: Tuple[str, ...]) -> Tuple[Tuple[Pattern[str], Tuple[Optional[str], ...]], ...]:
    """Each documented template as a whole-path pattern and its segments (None where a parameter is)."""
    compiled = []
    for template in templates:
        segments = str(template).split("/")
        literal = tuple(None if "{" in segment else segment for segment in segments)
        pattern = re.compile(re.sub(r"\\\{[^}]*\\\}", r"[^/]+", re.escape(str(template))))
        compiled.append((pattern, literal))
    return tuple(compiled)


def _cleared(path: str, segments: Iterable[int], templates: Tuple[str, ...]) -> bool:
    """True when ``path`` routes to a cleared template that has the same literal at every segment index."""
    wanted = list(segments)
    parts = path.split("/")
    for pattern, literal in _compiled_clearances(templates):
        if len(literal) == len(parts) and pattern.fullmatch(path) and all(
                literal[index] is not None and literal[index] == parts[index] for index in wanted):
            return True
    return False


# One-word summaries that are an imperative title ("Logout", "Shutdown", "Purge"); noun homographs such as
# "Run" or "Refund" name the resource, except these, which are action titles.
_TITLE_ACTION_HOMOGRAPHS = frozenset({"logout", "logoff", "signout", "login", "signin", "signup", "shutdown",
                                      "reboot", "restart", "abort"})
_TITLE_ACTIONS = (frozenset(_ACTIONS) | frozenset(_SIDE_EFFECT_ACTIONS)) - (_NOUN_HOMOGRAPHS - _TITLE_ACTION_HOMOGRAPHS)
# Events that a short title names as data ("Job run", "Payment refund", "Order checkout").
_PROSE_TRAILING_NOUNS = _TRAILING_NOUNS | frozenset({"run", "rerun", "retry", "refund", "checkout", "capture",
                                                     "login", "signup", "signin"})


# Look-alike letters of other scripts that a reader takes for ASCII (Unicode confusables, the
# Cyrillic and Greek letters that are visually identical to Latin ones).
_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u0451": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04bb": "h", "\u051b": "q",
    "\u051d": "w", "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0423": "Y", "\u0406": "I",
    "\u0408": "J", "\u0405": "S", "\u03bf": "o", "\u03b1": "a", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
    "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u0391": "A", "\u0392": "B", "\u0395": "E",
    "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X", "\u0585": "o", "\u057d": "u",
})
# The one intended relaxation of the POST identifier rules: a declared read-only POST on a
# collection whose name is the plural of a POST vocabulary word (POST /refunds/search). It applies
# only to a whole path piece; an operationId keeps main's rule (refundsAndSearch is refused), and
# every other form main refused stays refused (accepts, confirms, purges, logouts...).
_POST_COLLECTION_PLURALS = frozenset({"refunds", "bans", "unlocks", "kills", "declines", "drops", "retries"})

# A single-case word that starts with an action verb continues as an inflection or derivation of
# that verb (deleted, publishers, cancellations, enablement), or as the verb's object run together
# with it (deleteall, createreport). Only these suffixes, alone or after a doubled final consonant,
# make one word with the verb.
# "ship", "age", "ly", "less", "ful", "ness", "ism" and "ist" are not here: they do not make words
# from these verbs, so deleteship and updateage are a verb and its object.
_INFLECTION_SUFFIXES = frozenset({
    "s", "es", "d", "ed", "r", "er", "ers", "rs", "or", "ors", "ing", "ings", "ion", "ions", "ation", "ations",
    "ment", "ments", "able", "ables", "ible", "al", "als", "ance", "ances", "ence", "ences", "ee", "ees", "ive",
    "ives", "ory", "ories", "ure", "ures", "ant", "ants", "ent", "ents", "ity", "ities", "y", "ies", "ied", "ier",
    "iers", "ary", "aries",
})
# Suffixes after which a single-case word can continue with a second word (clearinghouse,
# importantnotes, acceptancetests): the inflected word and the rest are read as their camelCase
# spelling. "d", "ed", "s" and "r" are not here: deletedocument and createdraft are a verb and its
# object, and no rule can tell them from deleted-items without a dictionary.
_SPLIT_SUFFIXES = ("ations", "ation", "ments", "ment", "ances", "ance", "ences", "ence", "ings", "ing", "ions",
                   "ion", "ants", "ant", "ents", "ent")
_SPLIT_MIN_REST = 4
# Ordinary nouns that begin with a whole action verb.
_SINGLE_WORD_NOUNS = frozenset({"startup", "startups", "changelog", "changelogs"})
# Shorter verbs are not split out of a single-case word: too many ordinary nouns begin with them
# (payload, payroll, sendgrid, runtime, bandwidth, address).
_SINGLE_CASE_MIN_VERB = 5


def _inflection(verb: str, rest: str) -> bool:
    """True when ``verb + rest`` is one word: an inflection or derivation of ``verb``."""
    return rest in _INFLECTION_SUFFIXES or (len(rest) > 1 and rest[0] == verb[-1]
                                            and rest[1:] in _INFLECTION_SUFFIXES)


_STRONG_WRITE = _alternation(set(_COMPOUND_WRITE_VERBS))
_MODIFIER = r"(?:" + _alternation(set(_COMPOUND_MODIFIERS)) + r"\s+)?"
# A compound identifier that writes: a strong write verb after any conjunction,
# an ambiguous one directly after a read action (also behind a resource or
# controller prefix: Orders_GetOrSet, orders.getOrSet, OrdersController_getOrPut),
# either one optionally behind a modifier (getOrAutoCreate), or a conditional
# creation marker (createTableIfNotExists, computeIfAbsent, getIfAbsentPut).
_COMPOUND_WRITE = re.compile(
    r"\b(?:or|else|otherwise|and|then|also)\s+(?:it\s+)?" + _MODIFIER + _STRONG_WRITE
    + r"|\b" + _alternation(set(_COMPOUND_READ_ACTIONS)) + r"\s+(?:or|and|else)\s+" + _MODIFIER
    + _alternation(set(_ADJACENT_WRITE_VERBS) | set(_ACTIONS) | set(_POST_ACTIONS) | set(_SIDE_EFFECT_ACTIONS)
                   | set(_SIDE_EFFECT_PHRASES))
    + r"|\bif\s+not\s+exists?\b|\bunless\s+exists?\b"
    + r"|\b(?:compute|put|" + _STRONG_WRITE + r")\s+if\s+(?:absent|missing)\b"
    + r"|\bif\s+(?:absent|missing)\s+(?:put|" + _STRONG_WRITE + r")",
    re.IGNORECASE,
)
_POST_IDENTIFIER_LEADING = re.compile(r"^" + _alternation(set(_POST_IDENTIFIER_ACTIONS)), re.IGNORECASE)
# Prose that creates the resource when it is missing ("If the cart does not
# exist, a new one is created"): a missing-resource condition and a creation in
# the same clause. A past tense ("was created by another user") or a missing
# resource alone ("Returns 404 if not found") is not a write.
_MISSING_RESOURCE = re.compile(
    r"\bnot\s+(?:yet\s+)?exists?\b|\b(?:doesn|don|didn)\s+t\s+(?:yet\s+)?exist\b|\bnone\s+exists?\b"
    r"|\bno\s+\w+(?:\s+\w+)?\s+exists?\b|\b(?:is|are)\s+(?:missing|absent)\b|\bif\s+(?:missing|absent)\b"
    r"|\bnot\s+(?:found|present)\b",
    re.IGNORECASE,
)
_CREATED_ON_DEMAND = re.compile(
    r"\b(?:is|are|gets|get|(?:will|would|shall)\s+(?:\w+ly\s+)?be)\s+(?:(?:\w+ly|then|also|first|always)\s+)?"
    r"(?:created|generated|initialized|initialised|inserted|provisioned|allocated|registered|added|issued|"
    r"made|instantiated|spawned|persisted|saved|stored|upserted)\b"
    r"|\b(?:creates|generates|initializes|initialises|inserts|provisions|allocates|instantiates|spawns|"
    r"persists|upserts)\b",
    re.IGNORECASE,
)


class _SingleCaseWords:
    """Reads a word written in one case (deleteall, DELETEALL, getorcreate) as its camelCase spelling would be read.

    A word starts with an action verb of at least _SINGLE_CASE_MIN_VERB letters and continues
    with something other than an inflection or derivation of that verb: the verb and its object
    run together, which a case-insensitive router may route to DeleteAll. A read action, a
    conjunction and a write run together (getorcreate, findandmodify) are a compound write.
    """

    def __init__(self, verbs: Any, writes: Any, followers: bool, reads_as_action: Any) -> None:
        long_verbs = {verb for verb in verbs if len(verb) >= _SINGLE_CASE_MIN_VERB and " " not in verb}
        self._verbs = re.compile(r"(?:" + "|".join(sorted(long_verbs, key=lambda word: (-len(word), word))) + r")")
        # Inflected forms that do not begin with their base verb (deleting, submitting).
        inflected = {form for form in _word_forms(tuple(long_verbs)) if not any(
            form.startswith(verb) for verb in long_verbs)}
        self._inflected = re.compile(r"(?:" + "|".join(sorted(inflected, key=lambda word: (-len(word), word)))
                                     + r")") if inflected else None
        self._reads_as_action = reads_as_action
        self._side_effects = _SIDE_EFFECT_BASE if followers else frozenset()
        self._compound = re.compile(
            r"(?:" + "|".join(sorted(_COMPOUND_READ_ACTIONS, key=lambda word: (-len(word), word))) + r")"
            r"(?:or|else|otherwise|and|then|also)"
            r"(?:" + "|".join(sorted(_COMPOUND_MODIFIERS, key=lambda word: (-len(word), word))) + r")?"
            r"(?P<write>" + "|".join(sorted(set(writes), key=lambda word: (-len(word), word))) + r")"
        )

    def __call__(self, raw: str, words: str, routed: str) -> str:
        """``"action"``, ``"compound"`` or ``""`` for one identifier or path piece."""
        first = routed.split(" ", 1)[0] if routed else ""
        if len(first) <= 3:
            return ""
        # Where the writer marked word starts with a lower-to-upper case change (ReSettlement,
        # deletedItems, createdAt), a verb is split out only if one of them falls at its end
        # (DeLeTeAlL): the camelCase reading already decides the rest. The boundaries are read
        # only once a compound or a verb matched.
        compound = self._compound.match(first)
        if compound:
            rest = first[compound.end():]
            if (not rest or not _inflection(compound.group("write"), rest)) and not _case_boundaries(raw, first):
                return "compound"
        if len(first) <= _SINGLE_CASE_MIN_VERB or first in _SINGLE_WORD_NOUNS:
            return ""
        match = self._verbs.match(first)
        if not match:
            # deletingall, submittingorder: an inflected form that drops or doubles a letter.
            form = self._inflected.match(first) if self._inflected is not None else None
            if form and len(first) - form.end() >= 2:
                return self._camel_reading(raw, first, form.end())
            return ""
        verb = match.group(0)
        rest = first[len(verb):]
        if not rest or _inflection(verb, rest):
            return ""
        if verb in self._side_effects and rest in _followers_of(verb):
            return ""  # refundstatus reads as refundStatus: a noun compound for GET and HEAD.
        cut = _inflected_prefix(verb, rest)
        if cut:
            return self._camel_reading(raw, first, cut)
        boundaries = _case_boundaries(raw, first)
        if boundaries and len(verb) not in boundaries:
            return ""
        return "action"

    def _camel_reading(self, raw: str, first: str, cut: int) -> str:
        """The decision for ``first`` read as two words split at ``cut`` (clearinghouse as clearing house)."""
        boundaries = _case_boundaries(raw, first)
        if boundaries and cut not in boundaries:
            return ""
        return "action" if self._reads_as_action(first[:cut] + " " + first[cut:]) else ""


def _inflected_prefix(verb: str, rest: str) -> int:
    """The length of an inflected word at the start of ``verb + rest`` that a second word follows, or 0."""
    for doubled in (False, True):
        body = rest
        if doubled:
            if len(rest) < 2 or rest[0] != verb[-1]:
                continue
            body = rest[1:]
        for suffix in _SPLIT_SUFFIXES:
            if suffix.startswith(("i", "e")) and verb.endswith("e"):
                continue  # an e-final verb drops its e before these (creating), so this is not one
            if body.startswith(suffix) and len(body) - len(suffix) >= _SPLIT_MIN_REST:
                return len(verb) + int(doubled) + len(suffix)
    return 0


_CASE_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_FIRST_RUN = re.compile(r"[A-Za-z0-9]+")


def _case_boundaries(raw: str, first: str) -> frozenset:
    """Offsets in ``first`` (the folded first word) where ``raw`` changes from lower to upper case.

    Empty when the writer marked no word start, and also when the visible first word does not
    fold to ``first`` letter for letter (a folding that changes length): the piece is then read
    as written in one case, which is the stricter reading.
    """
    run = _FIRST_RUN.search(_visible(raw))
    if not run or run.group().lower() != first:
        return frozenset()
    return frozenset(match.start() for match in _CASE_BOUNDARY.finditer(run.group()))


class _ActionPatterns:
    def __init__(self, verbs: tuple[str, ...], methods: str, *, post: bool = False) -> None:
        word = _alternation(_word_forms(verbs))
        self.post = post
        # Identifiers and paths: every form of the vocabulary, as in main, and for a declared
        # read-only POST also the base and -ing forms of the side-effect words (refunding,
        # running). The one relaxation, a plural collection name as a whole path piece, is applied
        # by classify(piece=True) from _POST_COLLECTION_PLURALS.
        identifier_forms = set(_word_forms(verbs))
        if post:
            identifier_forms |= _SIDE_EFFECT_ING | _SIDE_EFFECT_BASE
        self.leading = re.compile(r"^" + _alternation(identifier_forms), re.IGNORECASE)
        self.conjoined = re.compile(r"\b(?:and|then|also)\s+(?:it\s+)?" + word, re.IGNORECASE)
        side_base = _alternation(set(_SIDE_EFFECT_BASE))
        # GET and HEAD: a following noun can make a noun compound (_followers_of); POST: never.
        side_head = side_base if post else _GET_SIDE_BASE
        side_inflected = _alternation(set(_SIDE_EFFECT_THIRD | _SIDE_EFFECT_ING))
        side_any = _alternation(set(_SIDE_EFFECT_BASE | _SIDE_EFFECT_THIRD | _SIDE_EFFECT_ING))
        determiner = _alternation(set(_CLAUSE_DETERMINERS))
        # Identifiers and paths: the base form leads (/payments/{id}/refund, purgeCache, log-out).
        self.side_effect = re.compile(r"^" + side_head, re.IGNORECASE)
        # "getItemAndRefund", "Returns the token and rotates its secret".
        self.side_conjoined = re.compile(
            r"\b(?:and|then|also)\s+(?:it\s+)?(?:" + side_head + r"|" + side_inflected + r"\s+"
            + determiner + r")",
            re.IGNORECASE,
        )
        alternative = tuple(verb for verb in verbs + _COMPOUND_WRITE_VERBS + _ADJACENT_WRITE_VERBS
                            if verb not in _PROSE_EXCLUDED_VERBS)
        # "Get or create a cart", "Fetch or generate an API key": a read action
        # coordinated with a write at the start of a clause.
        self.alternative = re.compile(
            r"^(?:" + _alternation(_word_forms(_POST_READ_INTENTS + ("return",))) + r"|look\s+up)"
            r"\s+(?:and\s+)?or\s+" + _alternation(_word_forms(alternative) | _SIDE_EFFECT_BASE | _SIDE_EFFECT_THIRD),
            re.IGNORECASE,
        )
        # "Returns the cart, or creates one if none exists": a third-person verb
        # with its own object or condition; "by email or login name" is not one.
        self.alternative_clause = re.compile(
            r"\bor\s+" + _alternation(_third_person(alternative) | _SIDE_EFFECT_THIRD)
            + r"\s+" + _alternation(set(_PROSE_OBJECTS)),
            re.IGNORECASE,
        )
        subject = (r"(?:(?:this|the)\s+(?:(?:" + methods + r")\s+)?"
                   r"(?:endpoint|operation|request|api|method|" + methods + r")\s+"
                   r"(?:(?:is\s+(?:used|designed|intended)\s+to|will|may|can|also|is)\s+)?"
                   r"|(?:will|may|can)\s+)")
        self.description = re.compile(r"^" + subject + "?" + word, re.IGNORECASE)
        # "Permanently deletes the job", "This endpoint asynchronously triggers a
        # rebuild": one or two -ly adverbs before the operation's own verb, which
        # then takes an object of its own (a determiner or pronoun). Without that
        # object the words are usually a noun phrase: "Weekly updates for the team",
        # "Daily transfers summary". A grammatical frame, not more vocabulary.
        self.adverbial = re.compile(
            r"^" + subject + r"?(?:[a-z]+ly\s+){1,2}" + word + r"\s+" + determiner,
            re.IGNORECASE,
        )
        self.informational = re.compile(
            r"^" + word + r"\s+(?:are|were)\s+(?:available|supported|listed|documented|possible)\b",
            re.IGNORECASE,
        )
        # Side effects in prose: after a subject ("This endpoint refunds"), as an imperative with
        # a following word that is not a metadata noun ("Refund a payment", not "Refund details"
        # or a one-word title "Refund"), or inflected with an object of its own ("Purges the
        # cache", "Permanently purges all caches"); "Refunds for a payment" is a noun phrase.
        self.side_description = re.compile(
            r"^" + subject + side_any
            + r"|^" + side_head + r"\s+\w"
            + r"|^" + side_inflected + r"\s+" + determiner
            + r"|^" + subject + r"?(?:[a-z]+ly\s+){1,2}" + side_any + r"\s+" + determiner,
            re.IGNORECASE,
        )
        # Phrasal verbs with their object in between: "Logs the user out", "Ends the current session".
        self.phrasal = re.compile(
            r"^" + subject + r"?(?:log|logs|sign|signs|shut|shuts|kick|kicks)\s+(?:\w+\s+){1,3}?(?:out|off|down)\b"
            r"|^" + subject + r"?(?:end|ends)\s+(?:(?:the|this|that|a|an|current|active|all|every|any|user|users|"
            r"their|your|its|his|her|my)\s+){0,3}sessions?\b"
            r"|^" + subject + r"?(?:mark|marks)\s+(?:\w+\s+){0,3}?as\s+(?:read|unread|seen|done)\b",
            re.IGNORECASE,
        )
        run_verbs = set(verbs) | set(_SIDE_EFFECT_ACTIONS) | (set(_POST_IDENTIFIER_ACTIONS) if post else set())
        writes = set(_COMPOUND_WRITE_VERBS) | set(_ADJACENT_WRITE_VERBS) | set(verbs) | set(_SIDE_EFFECT_ACTIONS)
        self.single_case = _SingleCaseWords(run_verbs, writes, followers=not post,
                                            reads_as_action=self._reads_as_action)
        self.short_verbs = frozenset(run_verbs)
        # Explicit write prose (R-3). A manner adverb before a verb with a bare object ("Permanently
        # deletes jobs older than 30 days"); a clearing verb in the third person with any object
        # ("Purges cached entries"); a modifier before an action ("Force logout of all users", not
        # "Bulk delete status"); a destructive noun before "of" ("Deletion of stale sessions", not
        # "Deletion status of a job" or "History of deletions").
        preposition = r"(?:for|of|by|to|in|on|at|with|from|about|as|per|and|or|when|if|after|before|during|via|into)"
        followers = _alternation(set(_NOUN_FOLLOWERS) | set(_RECORD_FOLLOWERS))
        adverb = (r"(?:permanently|immediately|irreversibly|irrevocably|forcibly|forcefully|instantly|"
                  r"asynchronously|synchronously|recursively|completely|automatically|unconditionally|silently|"
                  r"entirely|fully)")
        strong = _alternation(_word_forms(verbs))
        side = _alternation(set(_SIDE_EFFECT_BASE | _SIDE_EFFECT_THIRD | _SIDE_EFFECT_ING))
        # A side-effect word before a metadata noun is a noun compound ("Automatically refund status"
        # is not a clause); a vocabulary verb takes any object ("Immediately revokes keys").
        self.adverbial_bare = re.compile(
            r"^" + subject + r"?(?:" + adverb + r"\s+){1,2}(?:" + strong + r"\s+(?!" + preposition + r"\b)\w|"
            + side + r"\s+(?!" + preposition + r"\b|" + followers + r")\w)", re.IGNORECASE)
        self.clearing_third = re.compile(
            r"^" + subject + r"?(?:clears|purges|flushes|wipes|truncates|destroys|erases|nukes|obliterates)\s+(?!"
            + preposition + r"\b)\w", re.IGNORECASE)
        bases = _alternation(set(verbs) | set(_SIDE_EFFECT_BASE))
        self.modified = re.compile(r"^(?:force|forced|bulk|mass|batch|hard)\s+" + bases + r"(?!\s+" + followers + r")",
                                   re.IGNORECASE)
        self.nominal = re.compile(
            r"^(?:(?:the|a|an)\s+)?(?:(?:permanent|immediate|bulk|mass|forced|scheduled|automatic)\s+)?"
            r"(?:deletions?|removals?|purges?|purging|wipe|wiping|erasure|truncation|destruction|cancellation|"
            r"termination|revocation|deactivation|invalidation)\s+of\b", re.IGNORECASE)

    def _reads_as_action(self, words: str) -> bool:
        return bool(self.leading.search(words) or self.side_effect.search(words) or _trailing_action(words))

    def classify(self, raw: Any, words: Optional[str] = None, *, piece: bool = False) -> str:
        """``"action"``, ``"compound"`` or ``""`` for one identifier or path piece as written.

        It is read as words (deleteReport), in the single case a case-insensitive router
        compares (wItHdRaW) and, for a word written in one case, as the camelCase spelling the
        router may route it to (deleteall as deleteAll). ``words`` is ``_words(raw)`` when the
        caller has it already. ``piece`` marks a whole path piece: for a declared read-only POST,
        a piece that is exactly a listed collection plural (refunds) is a collection name.
        """
        if not isinstance(raw, str):
            return ""
        if words is None:
            words = _words(raw)
        if self.post and piece and words in _POST_COLLECTION_PLURALS:
            return ""
        # An ASCII piece without upper-case letters reads the same both ways.
        routed = words if raw.isascii() and raw == raw.lower() else _routed_words(raw)
        for reading in ((words,) if routed == words else (words, routed)):
            if self.leading.search(reading):
                return "action"
            if self.side_effect.search(reading):
                # A single noun-homograph piece (checkout) may be named by the next piece
                # (/checkout/sessions); the caller decides with noun_base_followed().
                return "noun_base" if piece and not self.post and reading in _NOUN_HOMOGRAPHS else "action"
            if _trailing_action(reading) or _medial_action(reading):
                return "action"
        kind = self.single_case(raw, words, routed)
        if not kind and any(" " not in reading and _short_compound(reading, self.short_verbs)
                            for reading in {words, routed}) and not _case_boundaries(raw, routed.split(" ")[0]):
            return "action"  # payinvoice, runjob, DROPALL
        if kind or raw.isascii() or not _mixes_scripts(raw):
            return kind
        # Look-alike letters of another script (r\u0435fund with a Cyrillic e) read as the ASCII
        # word they show; a router that compares bytes would not match them, a reader would.
        folded = _visible(raw).translate(_CONFUSABLES)
        if folded == _visible(raw):
            return ""
        kind = self.classify(folded, piece=piece)
        return "action" if kind == "noun_base" else kind

    def names_action(self, clause: str) -> bool:
        """Whether one prose clause (already read as words) names the operation's own action."""
        return bool((self.description.search(clause) and not self.informational.search(clause))
                    or self.adverbial.search(clause) or self.conjoined.search(clause)
                    or self.side_description.search(clause) or self.side_conjoined.search(clause)
                    or self.phrasal.search(clause) or self.adverbial_bare.search(clause)
                    or self.clearing_third.search(clause) or self.modified.search(clause)
                    or self.nominal.search(clause))

    def names_action_title(self, title: str) -> bool:
        """Whether a whole summary (as words) is an action title: "Logout", "Log out", "Session logout"."""
        if title in _TITLE_ACTIONS or (title in _SIDE_EFFECT_PHRASES):
            return True
        parts = title.split()
        return 2 <= len(parts) <= 4 and parts[-1] not in _PROSE_TRAILING_NOUNS and _trailing_action(title)


_READ_PATTERNS = _ActionPatterns(_ACTIONS, "get|head")
_POST_PATTERNS = _ActionPatterns(_POST_ACTIONS, "get|head|post", post=True)
_LEADING_READ_INTENT = re.compile(r"^" + _alternation(_word_forms(_POST_READ_INTENTS)), re.IGNORECASE)
# Retained names: the strong GET/HEAD vocabulary (all forms of _ACTIONS) is unchanged.
_LEADING_ACTION = _READ_PATTERNS.leading
_CONJOINED_ACTION = _READ_PATTERNS.conjoined


def _visible(value: str) -> str:
    """NFKC form without invisible format characters and combining marks.

    Compatibility forms (full-width letters, ligatures) read as the ASCII words
    a server router or code generator would see. A zero-width space, soft
    hyphen, word joiner or combining mark inside "Create" is dropped, not read
    as a word boundary, so it cannot hide the action word.
    """
    if value.isascii():
        return value
    value = unicodedata.normalize("NFKC", value)
    return "".join(char for char in value if unicodedata.category(char) not in ("Cf", "Mn", "Me"))


def _words(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    value = _visible(value)
    # Retain word boundaries for identifiers such as convertVideo/create_report,
    # including after an acronym: getORCreate, HTMLReport.
    value = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", value)
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", value)
    return re.sub(r"[^a-zA-Z0-9]+", " ", value).strip().lower()


def _mixes_scripts(value: Any) -> bool:
    """True when one word mixes ASCII letters with other letters (getOrCr\u0435ate with a Cyrillic \u0435).

    The ASCII-only word split would drop the look-alike letter and with it the
    action word, so such an identifier cannot be checked.
    """
    if not isinstance(value, str):
        return False
    value = _visible(re.sub(r"\{[^}]*\}", "", value))
    for word in re.findall(r"[^\W\d_]+", value):
        ascii_letters = any(char.isascii() for char in word)
        if ascii_letters and not word.isascii():
            return True
    return False


def _piece_kinds(patterns: _ActionPatterns, raw_pieces: List[str], word_pieces: List[str],
                 noun_bases: Optional[List[int]] = None) -> List[str]:
    """The kind of every path piece; a lone noun-homograph piece is named by the next piece.

    /v1/checkout/sessions is a noun compound split over two pieces; /checkout, /checkout/{id} and
    /payments/{id}/refund are actions. Only the next non-empty piece's first word is read. The
    indices of noun-homograph pieces read as actions this way are appended to ``noun_bases``.
    """
    kinds = []
    for raw, words in zip(raw_pieces, word_pieces):
        if "=" in raw:
            # A name=value piece (;kind=withdraw, =upsert,=true) gets the query string's rules for its
            # value (_path_pairs); only the name can be routed on.
            name = raw.split("=", 1)[0]
            kinds.append(patterns.classify(name, piece=True) if name else "")
        else:
            kinds.append(patterns.classify(raw, words, piece=True))
    for index, kind in enumerate(kinds):
        if kind == "noun_base":
            following = next((words for words in word_pieces[index + 1:] if words), "")
            first = following.split(" ", 1)[0]
            kinds[index] = "" if first and first in _followers_of(word_pieces[index]) else "action"
            if kinds[index] and noun_bases is not None:
                noun_bases.append(index)
    return kinds


# Not "/": an operationId the parser synthesizes for an operation without one is "<method>_<path>",
# and its path is checked, and reported, as the path. Write-signal detection keeps "__" as a
# namespace separator (users__add_user); read-method extraction omits "__" so FastAPI's "{id}/" +
# "_get" ("__get") never hides the verb at the start of the identifier.
_WRITE_NAMESPACE_SEPARATOR = re.compile(r"::|__|[.#]")
_READ_NAMESPACE_SEPARATOR = re.compile(r"::|[.#]")
_FASTAPI_METHOD_SUFFIX = re.compile(r"_+(?:get|head|post|put|patch|delete|options|trace)$")
_LOWER_SNAKE_IDENTIFIER = re.compile(r"[a-z0-9_]+")
_HTTP_METHOD_NAMES = frozenset({"get", "head", "post", "put", "patch", "delete", "options", "trace"})
# A Python function name after FastAPI's "{tag}-" prefix: lowercase snake_case with at least one
# underscore, so kebab-case operationIds (get-user, list-for-org) are not split.
_ROUTE_NAME = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+")


def _split_underscore_namespace(part: str) -> List[str]:
    """Peel leading PascalCase/camelCase namespace prefixes before ``_`` without splitting snake_case methods."""
    if "_" not in part or not any(char.isupper() for char in part) or not any(char.islower() for char in part):
        return [part]
    pieces = [piece for piece in part.split("_") if piece]
    idx = 0
    while idx < len(pieces) - 1 and any(char.isupper() for char in pieces[idx]):
        idx += 1
    if idx == 0:
        return [part]
    return pieces[:idx] + ["_".join(pieces[idx:])]


def _read_namespace_parts(raw: Any) -> List[str]:
    """Namespace parts for read-evidence extraction (operation_method_part)."""
    if not isinstance(raw, str):
        return []
    parts = [piece for part in _READ_NAMESPACE_SEPARATOR.split(raw) for piece in _split_underscore_namespace(part)]
    parts = [part for part in parts if re.search(r"[A-Za-z]", part)]
    return parts if len(parts) > 1 else []


def _namespace_parts(raw: Any) -> List[str]:
    """The parts of a namespaced operationId for write-signal detection (_mutation_signal).

    Takes the ordered union of the legacy separator split (dots, ::, #, __, plus _ when uppercase is
    present, so users__add_user and Payments_Refund stay WRITE) and _read_namespace_parts.
    """
    if not isinstance(raw, str):
        return []
    legacy = _WRITE_NAMESPACE_SEPARATOR.split(raw)
    if any(char.isupper() for char in raw):
        legacy = [piece for part in legacy for piece in part.split("_")]
    legacy = [part for part in legacy if re.search(r"[A-Za-z]", part)]
    legacy_out = legacy if len(legacy) > 1 else []
    read_out = _read_namespace_parts(raw)
    seen = set()
    merged: List[str] = []
    for item in legacy_out + read_out:
        if item not in seen:
            seen.add(item)
            merged.append(item)
    return merged


def _mutation_signal(endpoint: Dict[str, Any], patterns: _ActionPatterns, post: bool = False,
                     evidence: Optional[Any] = None) -> Tuple[str, str]:
    """The metadata field that names a write, and the rule: "action" or "compound".

    ``evidence`` replaces _read_evidence for the findings only metadata read evidence can clear;
    classify_read_operation uses it to tell whether such a finding was present at all.
    """
    read_evidence_of = _read_evidence if evidence is None else evidence
    raw_identifier = endpoint.get("operation_id", "")
    identifier = _words(raw_identifier)
    identifier_kind = patterns.classify(raw_identifier)
    if identifier_kind == "action" or patterns.conjoined.search(identifier) or (
            patterns.side_conjoined.search(identifier)) or (post and _POST_IDENTIFIER_LEADING.search(identifier)):
        return "operation_id", "action"
    if identifier_kind == "compound" or _COMPOUND_WRITE.search(identifier):
        return "operation_id", "compound"
    # The method part of a namespaced operationId reads like an operationId of its own.
    for part in _namespace_parts(raw_identifier):
        kind = patterns.classify(part)
        if kind == "action" or (post and _POST_IDENTIFIER_LEADING.search(_words(part))):
            return "operation_id", "action"
        if kind == "compound" or _COMPOUND_WRITE.search(_words(part)):
            return "operation_id", "compound"
    # Findings that only read evidence in the metadata can clear (_read_evidence): a bare homograph
    # in a path's action position or as the whole operationId, and, for GET and HEAD, a singular
    # noun-homograph resource name followed by an identifier (/refund/{id}). (field, word, homograph)
    clearable: List[Tuple[str, str, bool]] = []
    if isinstance(raw_identifier, str) and raw_identifier and not _SYNTHESIZED_OPERATION_ID.match(raw_identifier):
        readings = [_homograph_reading(_homograph_piece_words(raw_identifier))] + [
            _homograph_reading(_homograph_piece_words(part)) for part in _namespace_parts(raw_identifier)]
        if any(reading == "action" for reading, _ in readings):
            return "operation_id", "action"
        clearable += [("operation_id", word, True) for reading, word in readings[:1] if reading == "bare"]
    raw_path = str(endpoint.get("path", ""))
    # Object placeholders are data, not action names.
    path = re.sub(r"\{[^}]*\}", "", raw_path)
    parts = path.split("/")
    segments = [_words(part) for part in parts]
    noun_bases: List[int] = []
    kinds = _piece_kinds(patterns, parts, segments, noun_bases)
    raw_segments = raw_path.split("/")
    aligned = len(raw_segments) == len(parts)
    for index, kind in enumerate(kinds):
        if kind != "action":
            continue
        if (not post and aligned and index in noun_bases and raw_segments[index] == parts[index]
                and index + 1 < len(raw_segments) and _PURE_PARAMETER.fullmatch(raw_segments[index + 1])):
            clearable.append(("path", segments[index], False))
        else:
            return "path", "action"
    if any(post and _POST_IDENTIFIER_LEADING.search(words) for words in segments):
        return "path", "action"
    if "compound" in kinds or any(_COMPOUND_WRITE.search(words) for words in segments):
        return "path", "compound"
    homograph_segments = raw_segments if aligned else parts
    positions = _homograph_positions(homograph_segments)
    for index, segment in enumerate(homograph_segments):
        if "{" in segment:
            continue
        reading, word = _homograph_reading(_homograph_piece_words(segment.split(";", 1)[0]))
        if reading == "action":
            return "path", "action"
        if reading == "bare" and index in positions:
            clearable.append(("path", word, True))
    for field, word, homograph in clearable:
        if post or not read_evidence_of(endpoint, word, homograph):
            return field, "action"
    for field in ("summary", "description"):
        value = endpoint.get(field, "")
        if not isinstance(value, str):
            continue
        # Match affirmative operation clauses, not arbitrary mentions of
        # write verbs such as "Return the report created by POST".
        clauses = re.split(r"[.!?;\n]+", value)
        words = [_words(clause) for clause in clauses]
        if any(patterns.names_action(clause) for clause in words):
            return field, "action"
        if any(_homograph_clause(clause.split())[0] == "action" for clause in words):
            return field, "action"
        if field == "summary" and patterns.names_action_title(_words(value)):
            return field, "action"
        if any(patterns.alternative.search(clause) or patterns.alternative_clause.search(clause)
               or (_MISSING_RESOURCE.search(clause) and _CREATED_ON_DEMAND.search(clause))
               for clause in words):
            return field, "compound"
    return "", ""


def _has_read_intent(endpoint: Dict[str, Any]) -> bool:
    if _LEADING_READ_INTENT.search(_words(endpoint.get("operation_id", ""))):
        return True
    path = re.sub(r"\{[^}]*\}", "", str(endpoint.get("path", "")))
    if any(_LEADING_READ_INTENT.search(_words(part)) for part in path.split("/")):
        return True
    summary = endpoint.get("summary", "")
    return isinstance(summary, str) and bool(_LEADING_READ_INTENT.search(_words(summary)))


def read_only_risk(endpoint: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Return a safe-to-display signal if an operation may change state.

    GET/HEAD are refused only when their metadata explicitly suggests mutation.
    A POST is refused when its metadata uses the wider POST mutation vocabulary
    or does not name a read action. Other methods are not read operations and
    are gated by their callers. A method that is not a single valid method
    token is refused, as everywhere else. Metadata values are never echoed:
    specification prose can contain credentials or private examples. A benign
    summary cannot override a command-like path.
    """
    try:
        method = canonical_http_method(endpoint.get("method", ""))
    except InvalidHttpMethod:
        return invalid_method_risk()
    if method in READ_METHODS:
        signal, rule = _mutation_signal(endpoint, _READ_PATTERNS)
    elif method == "POST":
        if _mixes_scripts(endpoint.get("operation_id")) or _mixes_scripts(endpoint.get("path")):
            return {
                "safety_reason": "Read-only POST safety policy blocked an operationId or path that mixes ASCII and "
                                 "non-ASCII letters in one word; its action words cannot be checked; no request was sent",
                "safety_signal": "identifier_script",
            }
        signal, rule = _mutation_signal(endpoint, _POST_PATTERNS, post=True)
        if not signal and not _has_read_intent(endpoint):
            return {
                "safety_reason": "Read-only POST safety policy requires the path, operationId or summary to name a "
                                 "read action such as search, query or lookup; no request was sent",
                "safety_signal": "post_read_intent",
            }
    else:
        return None
    if not signal:
        return None
    if rule == "compound":
        return {
            "safety_reason": "Read-only safety policy blocked an operation that combines a read action with a "
                             "conditional or follow-up write (such as get-or-create, find-or-insert or "
                             "put-if-absent); no request was sent",
            "safety_signal": signal,
        }
    return {
        "safety_reason": "Read-only safety policy blocked an operation with explicit state-changing semantics; no request was sent",
        "safety_signal": signal,
    }


def read_clearance(endpoint: Dict[str, Any]) -> Optional[str]:
    """The template of a documented GET or HEAD operation that clears its literals for concrete paths, or None.

    An operation whose metadata passes read_only_risk and whose literal path segments contain an
    action homograph or a noun-homograph resource name (/gists/{gist_id}/star, /refund/{id}) lets
    a concrete path that routes to it keep that literal in the same segment (concrete_path_risk
    ``read_clearances``). Values in its parameters are never cleared.
    """
    try:
        method = canonical_http_method(endpoint.get("method", ""))
    except InvalidHttpMethod:
        return None
    if method not in READ_METHODS or read_only_risk(endpoint) is not None:
        return None
    path = str(endpoint.get("path", ""))
    words = {word for segment in path.split("/") if "{" not in segment
             for word in _homograph_piece_words(segment.split(";", 1)[0])}
    return path if words & (_HOMOGRAPHS | _NOUN_HOMOGRAPHS) else None


# --- RC-1: WRITE / READ / UNKNOWN classification of a documented read operation -------------------
#
# read_only_risk above is the WRITE-signal provider and keeps its decisions. The classification
# below adds the policy decision: an operation is READ only with consistent positive read evidence,
# UNKNOWN when it has neither a write signal nor that evidence, and UNKNOWN is refused unless the
# operator authorizes it. Specification metadata is untrusted: it can corroborate a read, it can
# never prove that an operation has no side effects.

SOURCE_READ_EVIDENCE = "policy:read_evidence"
SOURCE_METADATA_CLEARANCE = "specification_metadata_clearance"
SOURCE_OPERATOR = "operator_authorization"
SOURCE_BLANKET = "operator_blanket"
AUTHORIZATION_SOURCES = (SOURCE_READ_EVIDENCE, SOURCE_METADATA_CLEARANCE, SOURCE_OPERATOR, SOURCE_BLANKET)

# Signals that come only from specification metadata; every other signal (the path, an identifier
# that mixes scripts, an invalid method) is a hard signal that no authorization releases.
_METADATA_SIGNALS = frozenset({"operation_id", "summary", "description"})
# Read verbs that both existing read lists agree on (_POST_READ_INTENTS and _READ_EVIDENCE_VERBS):
# no word is added; ambiguous ones that only one list has (return, download, validate, estimate...)
# are not evidence of a read.
_CONSISTENT_READ_VERBS = tuple(verb for verb in _POST_READ_INTENTS if verb in _READ_EVIDENCE_VERBS)
# "Look up" is the two-word spelling of lookup, which the existing rules already read as a read action.
_LEADING_CONSISTENT_READ = re.compile(r"^(?:" + _alternation(_word_forms(_CONSISTENT_READ_VERBS)) + r"|look\s+up\b)",
                                      re.IGNORECASE)
# operationId namespaces: repos/get (GitHub), BillingService.refundPayment, Orders_GetById.
_OPERATION_PATH_SEPARATOR = re.compile(r"[/\\]")
_UNKNOWN_READ_REASON = ("Read-only safety policy blocked an operation without consistent read evidence (UNKNOWN); "
                        "authorize it explicitly with read_authorizations or --authorize-unverified-reads; "
                        "no request was sent")
_UNKNOWN_POST_REASON = ("Read-only safety policy blocked a declared read-only POST without consistent read evidence "
                        "(UNKNOWN); authorize it explicitly with read_authorizations; no request was sent")


def _ALWAYS(endpoint: Dict[str, Any], word: str, homograph: bool) -> bool:
    """Assume read evidence for every clearable finding (to tell whether only such findings exist)."""
    return True


def _NEVER(endpoint: Dict[str, Any], word: str, homograph: bool) -> bool:
    """Deny read evidence for every clearable finding (to tell whether metadata cleared one)."""
    return False


def operation_method_part(operation_id: Any) -> str:
    """The method part of an operationId, read namespace-aware, or "" when there is no usable one.

    ``repos/get`` -> ``get``, ``BillingService.getInvoice`` -> ``getInvoice``,
    ``Orders_GetById`` -> ``GetById``, ``VirtualMachines_Get`` -> ``Get``. On an all-lowercase
    snake_case identifier (no PascalCase namespace), a trailing HTTP method suffix after underscores
    (FastAPI's ``nudge_user_users__user_id__get``) is stripped so it never supplies read evidence:
    the verb at the start of the identifier decides. A lowercase ``__`` namespace
    (``users__get_user`` -> ``get_user``) and the ``{tag}-{route name}`` operationIds FastAPI
    recommends for client generation (``items-read_items`` -> ``read_items``) name their method
    after the namespace. A missing, blank or synthesized operationId (get_/x) is "".
    """
    if not isinstance(operation_id, str) or not operation_id.strip():
        return ""
    if _SYNTHESIZED_OPERATION_ID.match(operation_id):
        return ""
    last = [piece for piece in _OPERATION_PATH_SEPARATOR.split(operation_id) if piece.strip()]
    if not last:
        return ""
    method = last[-1]
    if _LOWER_SNAKE_IDENTIFIER.fullmatch(method) and _FASTAPI_METHOD_SUFFIX.search(method):
        stripped = _FASTAPI_METHOD_SUFFIX.sub("", method)
        return stripped if re.search(r"[A-Za-z]", stripped) else ""
    tag, dash, route_name = method.rpartition("-")
    # An identifier that already leads with a read verb (get-user_profile) keeps it: the prefix is
    # then the verb of a kebab-case name, not a FastAPI tag.
    if (dash and tag.strip() and _ROUTE_NAME.fullmatch(route_name)
            and not _LEADING_CONSISTENT_READ.search(_words(method))):
        return route_name
    namespaces = [piece for piece in method.split("__") if piece]
    if len(namespaces) > 1 and namespaces[-1].lower() not in _HTTP_METHOD_NAMES:
        # users__get_user; a last piece that is an HTTP method (Users__id__get) is FastAPI's suffix,
        # never the method part, so the identifier is then read whole.
        method = namespaces[-1]
    parts = _read_namespace_parts(method)
    return parts[-1] if parts else method


def read_evidence(endpoint: Dict[str, Any]) -> Tuple[bool, str]:
    """Whether the operation has positive read evidence in operationId without a summary write veto.

    The operationId's method part (namespace-aware, with trailing HTTP method suffixes stripped)
    must lead with a read verb. A summary alone is never read evidence; when present, it vetoes
    only when it matches an existing write or side-effect rule. Noun phrases ("User details",
    "Health check") and leading return/returns/download summaries do not contradict a read
    operationId. Values are never returned.
    """
    method_part = operation_method_part(endpoint.get("operation_id"))
    if not method_part:
        raw = endpoint.get("operation_id")
        synthesized = isinstance(raw, str) and bool(_SYNTHESIZED_OPERATION_ID.match(raw))
        return False, "synthesized_operation_id" if synthesized else "no_operation_id"
    reason = "operation_id_read"
    if not _LEADING_CONSISTENT_READ.search(_words(method_part)):
        if not _framework_read_action(endpoint):
            return False, "operation_id_not_read"
        reason = "operation_id_framework_read_action"
    summary = endpoint.get("summary")
    if isinstance(summary, str) and summary.strip():
        is_post = str(endpoint.get("method", "GET")).upper() == "POST"
        if _signal_of({"method": "POST" if is_post else "GET", "path": "/", "summary": summary}, is_post, _ALWAYS):
            return False, "summary_write_signal"
        visible = _visible(summary).strip()
        if visible[:1].isascii() and visible[:1].isalpha():
            if _LEADING_CONSISTENT_READ.search(_words(visible)):
                return True, "operation_id_and_summary_read"
            return True, reason
        return True, "summary_not_assessed"
    return True, reason


# drf-spectacular (Django REST framework) names a GET <path words>_list or <path words>_retrieve:
# DRF's read actions, with the verb at the end. Accepted only when every word before the suffix is a
# word of the operation's own path, so the identifier is the generator's and names nothing else.
_FRAMEWORK_READ_ACTION = re.compile(r"^([a-z0-9]+(?:_[a-z0-9]+)*)_(list|retrieve)$")
_PATH_WORD_SPLIT = re.compile(r"[^a-z0-9]+")


def _framework_read_action(endpoint: Dict[str, Any]) -> bool:
    """Whether a GET/HEAD operationId is drf-spectacular's ``<path words>_list`` or ``_retrieve``."""
    if str(endpoint.get("method", "")).upper() not in READ_METHODS:
        return False
    raw = endpoint.get("operation_id")
    match = _FRAMEWORK_READ_ACTION.fullmatch(raw) if isinstance(raw, str) else None
    if not match:
        return False
    path = str(endpoint.get("path", ""))
    literal = _PURE_PARAMETER.sub("/", path).lower()
    path_words = {word for word in _PATH_WORD_SPLIT.split(literal) if word}
    words = match.group(1).split("_")
    return bool(path_words) and all(word in path_words for word in words)


def _signal_of(endpoint: Dict[str, Any], post: bool, evidence: Any) -> str:
    patterns = _POST_PATTERNS if post else _READ_PATTERNS
    return _mutation_signal(endpoint, patterns, post=post, evidence=evidence)[0]


def _homograph_read_evidence(endpoint: Dict[str, Any]) -> bool:
    """Whether operationId pairs an action homograph with an object it reads (resolveHostname), without write veto."""
    method_part = operation_method_part(endpoint.get("operation_id"))
    id_words = _words(method_part).split()
    reading, word = _homograph_reading(id_words)
    if reading != "read" or id_words[0] != word:
        return False
    return not _signal_of(endpoint, False, lambda _ep, candidate, homograph: homograph and candidate == word)


def classify_read_operation(endpoint: Dict[str, Any]) -> Dict[str, Any]:
    """WRITE, READ or UNKNOWN for a documented GET, HEAD or POST operation.

    Returns ``risk_class``; ``risk`` (the refusal of a WRITE or UNKNOWN); ``hard`` (a WRITE signal no
    authorization can release); ``operator_clearable`` (a WRITE whose signals come only from
    metadata or, for GET and HEAD, from an action homograph that read evidence could clear);
    ``clearance`` (the template such a homograph lets through when the operator authorizes it);
    ``authorization_source`` for a READ (policy:read_evidence or
    specification_metadata_clearance); ``evidence`` (a fixed reason code). Nothing is echoed.
    """
    try:
        method = canonical_http_method(endpoint.get("method", ""))
    except InvalidHttpMethod:
        return {"risk_class": "WRITE", "risk": invalid_method_risk(), "hard": True, "operator_clearable": False,
                "clearance": None, "authorization_source": None, "evidence": "invalid_method"}
    if method not in READ_METHODS and method != "POST":
        return {"risk_class": "WRITE", "risk": {"safety_reason": _STATE_CHANGING_REASON, "safety_signal": "method"},
                "hard": True, "operator_clearable": False, "clearance": None, "authorization_source": None,
                "evidence": "write_method"}
    post = method == "POST"
    risk = read_only_risk(endpoint)
    has_evidence, reason = read_evidence(endpoint)
    unknown = {"risk_class": "UNKNOWN",
               "risk": {"safety_reason": _UNKNOWN_POST_REASON if post else _UNKNOWN_READ_REASON,
                        "safety_signal": "unverified_read"},
               "hard": False, "operator_clearable": True, "clearance": None, "authorization_source": None,
               "evidence": reason}
    if risk is not None:
        signal = risk.get("safety_signal", "")
        if post and signal == "post_read_intent":
            # No read action at all, and nothing names a write either: UNKNOWN, with the refusal the
            # read-only POST rule has always given.
            unknown["risk"] = dict(risk)
            return unknown
        path_only = {"method": method, "path": endpoint.get("path", "")}
        hard_path_risk = read_only_risk(path_only) if post else None
        if not post and _signal_of(path_only, False, _ALWAYS) == "path":
            hard_path_risk = read_only_risk(path_only)
        if hard_path_risk is not None and hard_path_risk.get("safety_signal") != "post_read_intent":
            return {"risk_class": "WRITE", "risk": dict(hard_path_risk), "hard": True,
                    "operator_clearable": False, "clearance": None, "authorization_source": None,
                    "evidence": "write_signal"}
        clearance = None
        if signal in _METADATA_SIGNALS:
            clearable = True
            if not post and _signal_of(path_only, False, _NEVER) == "path":
                clearance = str(endpoint.get("path", ""))
        elif not post and signal == "path":
            # A path finding is releasable only when read evidence could clear every one of them
            # (an action homograph); a vocabulary action in the path is hard.
            assumed = _signal_of(endpoint, False, _ALWAYS)
            clearable = assumed in _METADATA_SIGNALS or assumed == ""
            clearance = str(endpoint.get("path", "")) if clearable else None
        else:
            clearable = False
        return {"risk_class": "WRITE", "risk": dict(risk), "hard": not clearable, "operator_clearable": clearable,
                "clearance": clearance, "authorization_source": None, "evidence": "write_signal"}
    if not post and _signal_of(endpoint, False, _NEVER):
        if has_evidence or _homograph_read_evidence(endpoint):
            # Specification metadata cleared an action homograph with consistent read evidence:
            # still untrusted semantic evidence, recorded as specification_metadata_clearance.
            return {"risk_class": "READ", "risk": None, "hard": False, "operator_clearable": False, "clearance": None,
                    "authorization_source": SOURCE_METADATA_CLEARANCE, "evidence": "metadata_clearance"}
        unknown["clearance"] = str(endpoint.get("path", ""))
        return unknown
    if has_evidence:
        return {"risk_class": "READ", "risk": None, "hard": False, "operator_clearable": False, "clearance": None,
                "authorization_source": SOURCE_READ_EVIDENCE, "evidence": reason}
    return unknown


def read_decision(endpoint: Dict[str, Any], *, authorized: bool = False, blanket: bool = False) -> Dict[str, Any]:
    """The policy decision for one documented read operation.

    ``authorized`` is an explicit per-operation operator authorization (read_authorizations);
    ``blanket`` is --authorize-unverified-reads, which covers UNKNOWN GET and HEAD operations only.
    An authorization releases an UNKNOWN operation, or a WRITE whose signals come only from metadata
    (or a GET/HEAD action homograph read evidence could clear); it never releases a hard signal,
    and a POST is released only per operation. Returns the classification plus ``allowed``,
    ``authorization_source`` (when allowed), ``risk`` (when refused), ``operator_clearance`` (a
    template the operator's authorization lets keep its homograph literal) and
    ``authorization_ineffective`` (an authorization that could not release a hard signal).
    """
    decision = dict(classify_read_operation(endpoint))
    decision.update({"allowed": False, "operator_clearance": None, "authorization_ineffective": False})
    if decision["risk_class"] == "READ":
        decision["allowed"] = True
        return decision
    post = str(endpoint.get("method", "")).upper() == "POST"
    if decision["risk_class"] == "UNKNOWN":
        if authorized:
            decision.update({"allowed": True, "authorization_source": SOURCE_OPERATOR, "risk": None,
                             "operator_clearance": decision["clearance"]})
        elif blanket and not post:
            decision.update({"allowed": True, "authorization_source": SOURCE_BLANKET, "risk": None,
                             "operator_clearance": decision["clearance"]})
        return decision
    if authorized and decision["operator_clearable"]:
        decision.update({"allowed": True, "authorization_source": SOURCE_OPERATOR, "risk": None,
                         "operator_clearance": decision["clearance"]})
    elif authorized:
        decision["authorization_ineffective"] = True
    return decision


_READ_AUTHORIZATION_KEY = re.compile(r"(GET|HEAD|POST) (/\S*)")


def read_authorization_key(value: Any) -> Optional[str]:
    """The canonical ``METHOD /template`` of a read_authorizations entry, or None when it is malformed."""
    if not isinstance(value, str):
        return None
    parts = value.strip().split()
    if len(parts) != 2:
        return None
    key = f"{parts[0].upper()} {parts[1]}"
    return key if _READ_AUTHORIZATION_KEY.fullmatch(key) else None


# Body keys whose string value selects the action a POST endpoint performs:
# {"action": "create"}, {"op": "replace"} (JSON Patch), {"operationName": "CreateUser"},
# {"mode": "upsert"}, {"operationType": "mutation"}, {"actions": ["create"]}.
_BODY_ACTION_KEYS = frozenset({
    "action", "actions", "operation", "operations", "operation name", "operation type", "op", "ops", "op type",
    "command", "commands", "cmd", "cmds", "intent", "intents", "verb", "verbs",
    "mode", "write mode", "save mode", "insert mode", "update mode",
})
# Keys that override the HTTP method (Rails, Laravel and Symfony read "_method").
_BODY_METHOD_KEYS = frozenset({"method", "http method", "method override", "x http method override",
                               "x method override", "x http method"})
_WRITE_METHODS = frozenset({"PUT", "PATCH", "DELETE"})
# Every other method an override value can turn a read into: the methods the IANA HTTP Method
# Registry lists as not safe (RFC 9110 section 9.2.1), plus PURGE, the cache-invalidation method of
# Varnish, Fastly and nginx. Frameworks that honour _method (Rack, Express method-override, Symfony)
# accept these too. POST is not here: a read-only POST already is one, and those frameworks do not
# override a GET. A value that is no method ({"method": "card"}) is data.
_OTHER_OVERRIDE_WRITE_METHODS = frozenset({
    "ACL", "BASELINE-CONTROL", "BIND", "CHECKIN", "CHECKOUT", "CONNECT", "COPY", "LABEL", "LINK", "LOCK",
    "MERGE", "MKACTIVITY", "MKCALENDAR", "MKCOL", "MKREDIRECTREF", "MKWORKSPACE", "MOVE", "ORDERPATCH",
    "PROPPATCH", "PURGE", "REBIND", "UNBIND", "UNCHECKOUT", "UNLINK", "UNLOCK", "UPDATE",
    "UPDATEREDIRECTREF", "VERSION-CONTROL",
})
# A true flag whose name starts with one of these asks the endpoint to write:
# {"upsert": true}, {"createIfMissing": true}, {"auto_create": true}, {"save_search": true}.
_BODY_FLAG_VERBS = frozenset({
    "create", "insert", "upsert", "save", "persist", "store", "commit", "write", "overwrite",
    "ensure", "init", "initialize", "initialise", "provision", "register", "delete", "purge", "destroy",
})
# Also nouns: {"store": 1} filters by store 1, so only an explicit true counts.
_BODY_FLAG_NOUNS = frozenset({"store", "register"})
# Data fields named after a verb are filters, not switches: audit columns
# ({"create_by": 1}, {"update_time": ...}) and soft-delete markers ({"delete_flag": 1}).
_BODY_FIELD_SUFFIXES = frozenset({
    "flag", "flags", "status", "state", "time", "date", "at", "on", "by", "id", "ids", "uid", "count", "type",
    "user", "users", "name", "reason", "version", "timestamp", "ts", "no", "num", "number",
})
_BODY_FLAG_PREFIXES = frozenset({"auto", "allow", "should", "do", "force", "enable", "perform"})
# A false value for one of these runs the operation for real: {"dry_run": false}.
_BODY_DRY_RUN_KEYS = frozenset({"dry run", "dryrun", "validate only", "simulate", "simulation", "what if"})
_TRUE_VALUES = frozenset({"true", "yes", "on", "1"})
_EXPLICIT_TRUE_VALUES = frozenset({"true", "yes", "on"})
_FALSE_VALUES = frozenset({"false", "no", "off", "0"})
# GraphQL names; _graphql_mutation lexes documents with them.
_GRAPHQL_NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]*")
_LINE_END = re.compile(r"[\r\n]")
# Validated bodies are at most 64 KiB, far below this bound; it protects direct callers.
_BODY_MAX_NODES = 100000
_BODY_ACTION_VERBS = re.compile(
    r"^" + _alternation(_word_forms(_POST_ACTIONS) | set(_COMPOUND_WRITE_VERBS) | set(_ADJACENT_WRITE_VERBS)
                        | set(_SIDE_EFFECT_BASE) | {"copy", "mutation"}), re.IGNORECASE)
# Namespaced actions ("cart.create", "users:delete", "orders/bulk-insert") name
# the write in a later word; only unambiguous verbs count there ("dry run" is not a run).
_BODY_ACTION_ANY_WORD = (frozenset(_POST_ACTIONS) | frozenset(_COMPOUND_WRITE_VERBS)
                         | (frozenset(_SIDE_EFFECT_ACTIONS) - {"run", "rerun"}) | {"copy", "mutation"})
# A body or query action written in one case ("deleteall", "cart.DELETEALL", "getorcreate").
_BODY_SINGLE_CASE = _SingleCaseWords(set(_POST_ACTIONS) | set(_SIDE_EFFECT_ACTIONS) | set(_COMPOUND_WRITE_VERBS),
                                     set(_COMPOUND_WRITE_VERBS) | set(_ADJACENT_WRITE_VERBS) | set(_POST_ACTIONS)
                                     | set(_SIDE_EFFECT_ACTIONS), followers=False,
                                     reads_as_action=lambda words: bool(_BODY_ACTION_VERBS.search(words)))
# A run that is not executed: dry-run, test run, trial_run, mock run.
_NOT_EXECUTED = frozenset({"dry", "test", "trial", "practice", "mock", "simulated", "simulation", "fake", "preview",
                           "sample", "demo"})
_BODY_PIECE = re.compile(r"[^\W_]+")


# Request headers that make a server treat a request as another method.
_METHOD_OVERRIDE_HEADERS = frozenset({"x http method override", "x http method", "x method override",
                                      "http method override", "method override"})


def method_override_risk(name: Any, value: Any) -> bool:
    """True for a configured header that turns requests into a method other than GET or HEAD.

    Identity headers are sent with every request, GET included, so an
    override to POST, PUT, PATCH or DELETE would turn reads into writes.
    """
    return (isinstance(name, str) and _words(name) in _METHOD_OVERRIDE_HEADERS
            and isinstance(value, str) and value.strip().upper() not in {"", "GET", "HEAD"})


def _body_value_is(value: Any, words: frozenset) -> bool:
    if isinstance(value, bool):
        return ("true" if value else "false") in words
    if type(value) is int:
        return str(value) in words
    if type(value) is float:
        return value in (0.0, 1.0) and str(int(value)) in words
    return isinstance(value, str) and value.strip().lower() in words


def _skip_graphql_ignored(text: str, index: int) -> int:
    """Skip GraphQL ignored tokens: white space, line ends, commas, byte order marks and comments."""
    length = len(text)
    while index < length:
        char = text[index]
        if char == "#":
            line_end = _LINE_END.search(text, index)
            index = line_end.start() if line_end else length
        elif char == "," or char == "\ufeff" or char.isspace():
            index += 1
        else:
            break
    return index


def _graphql_mutation(text: str) -> bool:
    """True when a string holds a GraphQL mutation operation.

    Lexes the text once like a GraphQL server: comments and string literals
    are skipped, so "mutation" inside them is not a keyword. The keyword must
    be followed, after ignored tokens (white space, commas, comments, byte
    order marks) and an optional name, by a selection set, variable
    definitions or a directive, and a selection set must follow somewhere:
    "mutation testing" and "mutation (genetics)" are text.
    """
    last_brace = text.rfind("{")
    if last_brace < 0 or "mutation" not in text:
        return False
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char == "#":
            line_end = _LINE_END.search(text, index)
            index = line_end.start() if line_end else length
        elif char == '"':
            if text.startswith('"""', index):
                end = text.find('"""', index + 3)
                index = length if end < 0 else end + 3
            else:
                index += 1
                while index < length and text[index] not in '"\r\n':
                    index += 2 if text[index] == "\\" else 1
                index += 1
        elif char == "_" or ("a" <= char <= "z") or ("A" <= char <= "Z"):
            name = _GRAPHQL_NAME.match(text, index)
            index = name.end() if name else index + 1
            if name and name.group() == "mutation":
                after = _skip_graphql_ignored(text, index)
                operation_name = _GRAPHQL_NAME.match(text, after)
                if operation_name:
                    after = _skip_graphql_ignored(text, operation_name.end())
                if after < length and text[after] in "{(@" and last_brace >= after:
                    return True
        else:
            index += 1
    return False


def _action_names_write(value: str) -> bool:
    words = _words(value).split()
    if len(words) > 1 and words[1] == "with":
        return False  # A filter operator: startsWith, endsWith, beginsWith.
    if _BODY_ACTION_VERBS.search(" ".join(words)) or any(word in _BODY_ACTION_ANY_WORD for word in words[1:]):
        return True
    for index in range(1, len(words)):
        # A namespaced run (jobs:run, force_run, tasks/run-now), not a dry run.
        if words[index] in {"run", "rerun"} and words[index - 1] not in _NOT_EXECUTED:
            return True
    for index in range(len(words) - 1):
        # A two-word action in any position: user.log_out, node.shut_down, session.end_session.
        if words[index] + " " + words[index + 1] in _SIDE_EFFECT_PHRASES:
            return True
    for piece in _BODY_PIECE.findall(_visible(value)):
        piece_words = _words(piece)
        routed = piece_words if piece.isascii() and piece == piece.lower() else _routed_words(piece)
        if _BODY_SINGLE_CASE(piece, piece_words, routed):
            return True
    # An action homograph with an object it acts on, as in an operationId (openTicket, close_account,
    # tickets.openTicket, v1.openTicket, tickets.openticket). Alone it is a state filter (?mode=open,
    # ?status=closed), and with an object it reads it is a read (openOrders, resolveHostname).
    if _homograph_reading(_homograph_piece_words(value))[0] == "action":
        return True
    parts = re.split(r"(?:::|__|[.:/#])+", value)
    return len(parts) > 1 and any(_homograph_reading(_homograph_piece_words(part))[0] == "action"
                                  for part in parts if part)


def _flag_asks_for_write(key: str, value: Any) -> bool:
    words = key.split()
    while len(words) > 1 and words[0] in _BODY_FLAG_PREFIXES:
        words = words[1:]
    if not words or words[0] not in _BODY_FLAG_VERBS:
        return False
    if len(words) > 1 and words[-1] in _BODY_FIELD_SUFFIXES:
        return False  # A data field such as create_by or delete_flag.
    return _body_value_is(value, _EXPLICIT_TRUE_VALUES if words[0] in _BODY_FLAG_NOUNS else _TRUE_VALUES)


def _graphql_operations(text: str) -> Optional[List[Tuple[str, str]]]:
    """The (type, name) of every operation in a GraphQL document, or None when ``text`` is not one.

    Lexes like a GraphQL server: comments and string literals are skipped; at brace depth 0 the
    keywords query, mutation and subscription start an operation, an optional name follows, and a
    bare selection set is an anonymous query; fragment definitions are not operations.
    """
    operations: List[Tuple[str, str]] = []
    depth, index, length = 0, 0, len(text)
    while index < length:
        char = text[index]
        if char == "#":
            line_end = _LINE_END.search(text, index)
            index = line_end.start() if line_end else length
        elif char == '"':
            if text.startswith('"""', index):
                end = text.find('"""', index + 3)
                index = length if end < 0 else end + 3
            else:
                index += 1
                while index < length and text[index] not in '"\r\n':
                    index += 2 if text[index] == "\\" else 1
                index += 1
        elif char == "{":
            if depth == 0:
                operations.append(("query", ""))  # a bare selection set is an anonymous query
            depth += 1
            index += 1
        elif char == "}":
            depth -= 1
            if depth < 0:
                return None
            index += 1
        elif depth == 0 and (char == "_" or char.isalpha()):
            name = _GRAPHQL_NAME.match(text, index)
            if not name:
                return None
            index = name.end()
            keyword = name.group()
            if keyword in ("query", "mutation", "subscription"):
                after = _skip_graphql_ignored(text, index)
                operation_name = _GRAPHQL_NAME.match(text, after)
                label = operation_name.group() if operation_name else ""
                if operation_name:
                    index = operation_name.end()
                # Skip variable definitions and directives up to the selection set.
                brace = text.find("{", index)
                if brace < 0:
                    return None
                operations.append((keyword, label))
                depth += 1
                index = brace + 1
            elif keyword == "fragment":
                brace = text.find("{", index)
                if brace < 0:
                    return None
                operations.append(("fragment", ""))
                depth += 1
                index = brace + 1
            else:
                return None
        elif depth == 0 and not (char == "," or char == "\ufeff" or char.isspace()):
            return None  # anything else between definitions is a syntax error the server rejects
        else:
            index += 1
    if depth != 0:
        return None
    found = [operation for operation in operations if operation[0] != "fragment"]
    return found or None


def _graphql_selects_query(request: Dict[str, Any]) -> bool:
    """True when a GraphQL request body names, in operationName, a read operation of its own document.

    The operation name is then a label chosen by the client, not an action: GetRefund in
    "query GetRefund { refund { id } }"; a subscription reads as well. A document with any
    mutation, an operation name without a document (a persisted query), a name that no operation
    of the document has, or an anonymous operation is not proof, and the name is read as an action
    as before.
    """
    document = name = None
    for key, value in request.items():
        normalized = _words(str(key))
        if normalized == "query" and isinstance(value, str):
            document = value
        elif normalized == "operation name" and isinstance(value, str):
            name = value
    if document is None or not name or _graphql_mutation(document):
        return False
    operations = _graphql_operations(document)
    if not operations:
        return False
    return any(kind in ("query", "subscription") and label == name for kind, label in operations) and all(
        kind != "mutation" for kind, _ in operations)


def _body_write_kind(body: Any, *, query: bool = False) -> Optional[str]:
    """The kind of write a request body or query asks for, or None. Keys and values are never returned.

    ``query`` marks a query string: an override to POST turns a GET into a POST there, as the
    X-HTTP-Method-Override header does, so it is refused like the header.
    """
    stack: List[Tuple[Any, Optional[str]]] = [(body, None)]
    nodes = 0
    while stack:
        value, key = stack.pop()
        nodes += 1
        if nodes > _BODY_MAX_NODES:
            return "more data than can be checked"
        if isinstance(value, dict):
            label = _graphql_selects_query(value)
            for name, child in value.items():
                child_key = _words(str(name))
                if label and child_key == "operation name":
                    continue  # the label of the selected query operation
                stack.append((child, child_key))
            continue
        if isinstance(value, list):
            stack.extend((child, key) for child in value)
            continue
        if isinstance(value, str):
            if _graphql_mutation(value):
                return "a GraphQL mutation"
            text = value.strip()
            if text[:1] in ("{", "[") and text[-1:] in ("}", "]"):
                # JSON sent as text ({"request": "{\"action\": \"delete\"}"}) is checked like the body.
                try:
                    stack.append((json.loads(text), key))
                    continue
                except ValueError:
                    pass
                except RecursionError:
                    return "more data than can be checked"
        if key is None:
            continue
        if key in _BODY_ACTION_KEYS:
            if isinstance(value, str) and _action_names_write(value):
                return "an action that names a write"
        elif key in _BODY_METHOD_KEYS:
            if isinstance(value, str):
                override = value.strip().upper()
                if override in _WRITE_METHODS:
                    return "an HTTP method override to PUT, PATCH or DELETE"
                if override in _OTHER_OVERRIDE_WRITE_METHODS:
                    return "an HTTP method override to another state-changing method"
                if query and override == "POST":
                    return "an HTTP method override to POST"
        elif key in _BODY_DRY_RUN_KEYS:
            if _body_value_is(value, _FALSE_VALUES):
                return "a dry-run switch turned off"
        elif _flag_asks_for_write(key, value):
            return "a flag that asks for a write"
    return None


def read_only_body_risk(body: Any) -> Optional[Dict[str, str]]:
    """Return a safe-to-display reason if a declared read-only POST body asks for a write.

    The body is the operator's own selector, sent unchanged by every identity.
    A body that selects a write cannot be read-only whatever the operation is
    called: a GraphQL mutation, an action, mode or JSON Patch "op" naming a
    write (also "cart.create", "users:delete"), an HTTP method override to a
    state-changing method, a true create/upsert/save flag, or a dry-run switch
    turned off, also inside JSON sent as a string. Keys and values are never
    echoed. Ordinary filters ({"deleted": true}, {"create_by": 1},
    {"delete_flag": 1}, {"sort": "updated_at"}, {"query": "mutation testing"})
    are not refused. A body without these markers is not proven read-only.

    The body is checked as the JSON the request carries, not as the Python
    object: a tuple is the array it is sent as, keys are strings. A value JSON
    cannot carry (a set, NaN, an arbitrary object) cannot be sent and is
    refused rather than checked in a form the server would never see.
    """
    try:
        view = json.loads(json.dumps(body, ensure_ascii=False, allow_nan=False))
    except (TypeError, ValueError, RecursionError):
        kind: Optional[str] = "a value that cannot be sent as JSON"
    else:
        kind = _body_write_kind(view)
    if kind is None:
        return None
    return {"safety_reason": f"Read-only POST body contains {kind}; no request was sent",
            "safety_signal": "request_body"}


def query_write_risk(url: str) -> Optional[Dict[str, str]]:
    """Refuse a request URL whose query string asks for a write (?upsert=true, ?_method=DELETE, ?dry_run=false).

    The query rules are those of read_only_body_risk; ordinary query data
    (?page=2, ?include_deleted=true, ?store=1, ?create_time=...) is not refused.
    """
    try:
        query = urlsplit(url).query
    except ValueError:
        return None  # read_path_risk refuses what cannot be parsed.
    if not query:
        return None
    kind = _body_write_kind([{name: value} for name, value in parse_qsl(query, keep_blank_values=True)], query=True)
    if kind is None:
        return None
    return {"safety_reason": f"Read-only safety policy blocked a query string that contains {kind}; "
                             "no request was sent",
            "safety_signal": "query"}


_AMBIGUOUS_PATH_REASON = "Read-only safety policy blocked an ambiguous request path; no request was sent"
_STATE_CHANGING_REASON = ("Read-only safety policy blocked an operation with explicit state-changing semantics; "
                          "no request was sent")
_COMPOUND_REASON = ("Read-only safety policy blocked an operation that combines a read action with a "
                    "conditional or follow-up write (such as get-or-create, find-or-insert or "
                    "put-if-absent); no request was sent")
_POST_PATH_REASON = ("Read-only safety policy blocked a POST path with explicit state-changing semantics; "
                     "no request was sent")


def relative_request_path(url: str, base_url: str = "") -> str:
    """Return the path of ``url`` below the path of ``base_url``, exactly as it is sent.

    Only a whole-segment prefix equal to the base path is removed: the base URL
    is operator configuration, while everything after it comes from the
    specification and parameter values and must be checked. Any other path is
    returned unchanged, so stripping can only narrow the checked text to what
    follows the configured base, never hide part of it. The comparison is
    case-sensitive and undecoded; a mismatch checks the whole path, which is
    stricter.
    """
    request_path = urlsplit(url).path or "/"
    base_path = urlsplit(base_url).path.rstrip("/") if base_url else ""
    if base_path and request_path == base_path:
        return "/"
    if base_path and request_path.startswith(base_path + "/"):
        return request_path[len(base_path):]
    return request_path


def _routed_words(value: str) -> str:
    """``value`` in the single case a case-insensitive router compares it in.

    Upper- then lower-casing maps every spelling such a router treats as equal
    onto one: any mix of cases (wItHdRaW), the dotless and dotted I (wıthdraw,
    WİTHDRAW), the long s and the Kelvin sign; NFKC first folds compatibility
    forms (full width). .NET OrdinalIgnoreCase (ASP.NET Core routing), and
    Express or Spring with case-insensitive matching, route these to the action.
    There is no camelCase split: a router compares the whole piece.
    """
    folded = _visible(_visible(value).upper().lower())
    return re.sub(r"[^a-z0-9]+", " ", folded).strip()


def _path_pairs(path: str) -> List[Tuple[str, str]]:
    """The ``name=value`` pairs of a path's pieces, as OpenAPI serialises them.

    Matrix parameters (``;name=value``) and exploded objects in simple
    (``name=value,name=value``) or label (``.name=value.name=value``) style
    carry the same data a query string does.
    """
    pairs: List[Tuple[str, str]] = []
    for segment in path.split("/"):
        for piece in segment.split(";"):
            for token in re.split(r"[,.]" if piece.startswith(".") else ",", piece):
                name, separator, value = token.partition("=")
                if separator and name:
                    pairs.append((name, value))
    return pairs


def concrete_path_risk(method: str, path: str, *, read_clearances: Iterable[str] = ()) -> Optional[Dict[str, str]]:
    return _concrete_path_risk(method, path, read_clearances, bare_homographs=True)


def _concrete_path_risk(method: str, path: str, read_clearances: Iterable[str], *,
                        bare_homographs: bool) -> Optional[Dict[str, str]]:
    """Refuse a concrete read path whose segments, including filled values, name a mutation.

    ``path`` is what the server routes: parameter values have already replaced
    the template placeholders, so nothing in it is skipped as a placeholder and
    no documented template can certify it. GET/HEAD use the read vocabulary,
    POST (sent only for operator-declared read-only operations) the wider POST
    vocabulary; other methods are not reads and are gated by their callers.

    The literal-path rules of read_only_risk apply to every segment and matrix
    piece (a router may ignore matrix pieces, a handler may not), as sent and
    once decoded: a leading action word, read as words (deleteReport) and in
    the one case a case-insensitive router compares (wItHdRaW), or a compound
    write (getOrCreate). The decoded path is also read without brace groups, as
    read_only_risk reads a literal path, so this check is never weaker than the
    literal-path rule; the result is the same for a literal path and for a
    template filled with the same values. Filled values are data, so
    identifier abbreviations stay a template-only rule, as for POST paths, and
    a value a router does not dispatch on (a matrix value, a later array
    element, a value behind a literal prefix) is data as in a query string.
    A ``name=value`` pair in a path piece gets the query string's write-switch
    rules (?action=delete and ;action=delete alike). A method that is not a
    single valid method token is refused rather than treated as a method this
    check does not cover.

    An action homograph (close, resume, resolve, scale...) in the last piece or the piece before
    it, and a singular noun-homograph resource name (/refund/re_1), are refused unless, for GET and
    HEAD, ``read_clearances`` holds a documented template that the path routes to with the same
    literal in the same segment: the template's metadata cleared it (read_only_risk). A value in a
    template's parameter is never cleared. Without clearances every such path is refused.
    """
    try:
        verb = canonical_http_method(method)
    except InvalidHttpMethod:
        return invalid_method_risk()
    clearances = tuple(str(template) for template in read_clearances) if verb in READ_METHODS else ()
    if verb in READ_METHODS:
        patterns, reason, compound = _READ_PATTERNS, _STATE_CHANGING_REASON, _COMPOUND_REASON
    elif verb == "POST":
        patterns, reason, compound = _POST_PATTERNS, _POST_PATH_REASON, _POST_PATH_REASON
    else:
        return None
    try:
        decoded = unquote(path, errors="strict")
    except UnicodeDecodeError:
        decoded = path
    for candidate in {path, decoded, re.sub(r"\{[^}]*\}", "", decoded)}:
        candidate_segments = candidate.split("/")
        raw_pieces: List[str] = []
        piece_segments: List[int] = []
        for segment_index, part in enumerate(candidate_segments):
            for piece in part.split(";"):
                raw_pieces.append(piece)
                piece_segments.append(segment_index)
        # Each piece is read as words, in the router's single case and, when written in one
        # case, as its camelCase spelling (_ActionPatterns.classify).
        pieces = [_words(piece) for piece in raw_pieces]
        noun_bases: List[int] = []
        kinds = _piece_kinds(patterns, raw_pieces, pieces, noun_bases)
        to_clear = set()
        for index, piece_kind in enumerate(kinds):
            if piece_kind != "action":
                continue
            segment_index = piece_segments[index]
            if clearances and index in noun_bases and candidate_segments[segment_index] == raw_pieces[index]:
                to_clear.add(segment_index)
            else:
                return {"safety_reason": reason, "safety_signal": "path"}
        if "compound" in kinds or any(_COMPOUND_WRITE.search(words) for words in pieces):
            return {"safety_reason": compound, "safety_signal": "path"}
        positions = _homograph_positions(candidate_segments)
        for segment_index, segment in enumerate(candidate_segments):
            reading, _ = _homograph_reading(_homograph_piece_words(segment.split(";", 1)[0]))
            if reading == "action" or (bare_homographs and reading == "bare" and segment_index in positions
                                       and not clearances):
                return {"safety_reason": reason, "safety_signal": "path"}
            if bare_homographs and reading == "bare" and segment_index in positions:
                to_clear.add(segment_index)
        if to_clear and not _cleared(candidate, to_clear, clearances):
            return {"safety_reason": reason, "safety_signal": "path"}
    pairs = _path_pairs(decoded) if "=" in decoded else []
    kind = _body_write_kind([{name: value} for name, value in pairs]) if pairs else None
    if kind is not None:
        return {"safety_reason": f"Read-only safety policy blocked a path parameter that contains {kind}; "
                                 "no request was sent",
                "safety_signal": "path"}
    return None


def post_path_risk(path: str) -> Optional[Dict[str, str]]:
    """Refuse a concrete POST path whose segments, including filled values, name a mutation."""
    return concrete_path_risk("POST", path)


def concrete_request_risk(method: str, url: str, base_url: str = "", *,
                          read_clearances: Iterable[str] = ()) -> Optional[Dict[str, str]]:
    """The specification-free read-only check of one concrete request URL.

    This is the base read-only policy: it depends on nothing but its arguments,
    so it holds however an auditor or a transport is configured or extended.
    The method must be a single valid method token (see canonical_http_method);
    any other spelling is refused. GET, HEAD and POST are the methods the
    auditor reads with. The whole URL is checked for routing ambiguity first,
    then the path below ``base_url`` for state-changing segments. A URL that
    cannot be parsed is refused rather than passed: a check that cannot run
    must not let the request leave. Other valid methods (the separately gated
    PATCH/PUT writes, for example) are left to their callers. ``read_clearances``
    are documented GET/HEAD templates whose metadata cleared an action homograph
    or a singular resource name (see concrete_path_risk); they are fixed by the
    caller and clear nothing else.
    """
    try:
        verb = canonical_http_method(method)
    except InvalidHttpMethod:
        return invalid_method_risk()
    if verb not in CHECKED_METHODS:
        return None
    try:
        if verb == "POST" and _ENCODED_SEPARATOR.search(urlsplit(url).path):
            return unparseable_request_risk()
        return read_path_risk(url) or concrete_path_risk(verb, relative_request_path(url, base_url),
                                                         read_clearances=read_clearances)
    except (AttributeError, TypeError, ValueError):
        return unparseable_request_risk()


_TARGET_PATH_REASON = ("Read-only safety policy blocked a target whose own path names a state-changing action; "
                       "every request is sent below it; no request was sent")


# Words that end a service name in a base path (/upload-gateway, /deposit-gw/api): the segment is a
# prefix the requests are routed below, not an endpoint.
_SERVICE_WORDS = frozenset({"api", "apis", "gateway", "gateways", "gw", "service", "services", "svc", "server",
                            "servers", "proxy", "backend", "app", "apps", "edge", "portal", "rest", "rpc"})


def _target_segments(base_url: str) -> Optional[List[Tuple[int, str, str]]]:
    """(1-based position, segment as sent, segment once decoded) of the target path; None if unparseable."""
    try:
        path = urlsplit(str(base_url)).path
    except ValueError:
        return None
    result = []
    for position, segment in enumerate((segment for segment in path.split("/") if segment), start=1):
        try:
            decoded = unquote(segment, errors="strict")
        except UnicodeDecodeError:
            decoded = segment
        result.append((position, segment, decoded))
    return result


def _is_service_segment(text: str) -> bool:
    words = _words(text).split()
    return bool(words) and words[-1] in _SERVICE_WORDS


def target_path_action_segments(base_url: str) -> List[int]:
    """The 1-based positions of the target path segments that name a state-changing action (RC-2).

    Every segment is read with the GET/HEAD path rules, as sent and once decoded. A segment that ends
    with a service word (gateway, api, service...) is a service name; a bare action homograph (an
    API Gateway stage named test) is reported by target_path_warnings, not here.
    """
    segments = _target_segments(base_url)
    if not segments:
        return []
    positions = []
    for position, raw, decoded in segments:
        if _is_service_segment(decoded):
            continue
        if any(_concrete_path_risk("GET", "/" + text, (), bare_homographs=False) for text in dict.fromkeys((raw, decoded))):
            positions.append(position)
    return positions


def target_path_risk(base_url: str) -> Optional[Dict[str, str]]:
    """Refuse a target base URL whose own path names an action in any segment (RC-2).

    The base path is the operator's configuration and is not read as data on every request: every
    request of a scan is sent below it. A segment that names an action, the last one
    (http://host/admin/impersonate) or an earlier one (http://host/admin/impersonate/api/v1),
    would put every request below an action endpoint, so the target is refused unless the
    operator explicitly authorizes that exact path. A segment that ends with a service word is a
    prefix; a bare homograph is a warning (target_path_warnings). An unparseable URL is refused;
    ambiguity of the base path is refused on every request by read_path_risk.
    """
    if _target_segments(base_url) is None:
        return unparseable_request_risk()
    if target_path_action_segments(base_url):
        return {"safety_reason": _TARGET_PATH_REASON, "safety_signal": "target_path"}
    return None


_TARGET_HOMOGRAPH_WARNING = ("A segment of the target path is a word that can name an action (close, test, post...); "
                             "it is treated as a prefix; confirm that the target is a read-only prefix")


def target_path_warnings(base_url: str) -> List[Dict[str, Any]]:
    """Warnings, not refusals, about the target's own path.

    A segment that names an action is refused by target_path_risk (RC-2), in any position. A segment
    that is a bare action homograph (an API Gateway stage named test) is reported here with signal
    ``target_path_homograph``. A segment that ends with a service word is a service name. Each
    warning gives the segment's 1-based position and a fixed text; no segment is echoed. An
    unparseable URL gives no warnings: target_path_risk refuses it.
    """
    segments = _target_segments(base_url)
    if not segments:
        return []
    actions = set(target_path_action_segments(base_url))
    warnings: List[Dict[str, Any]] = []
    for position, _, text in segments:
        if position in actions or _is_service_segment(text):
            continue
        if _homograph_reading(_homograph_piece_words(text))[0] == "bare":
            warnings.append({"segment": position, "safety_signal": "target_path_homograph",
                             "safety_reason": _TARGET_HOMOGRAPH_WARNING})
    return warnings


def target_path_authorization_matches(base_url: str, authorization: Any) -> bool:
    """Whether an operator's target path authorization covers ``base_url`` (RC-2).

    ``True`` authorizes the configured target's own path. A string authorizes exactly that path:
    it must equal the target's path (a trailing slash is ignored); any other value authorizes
    nothing. The authorization covers the base path only, never an operation path or any other
    signal of a request.
    """
    if authorization is True:
        return True
    if not isinstance(authorization, str) or not authorization.strip():
        return False
    try:
        target_path = urlsplit(str(base_url)).path
    except ValueError:
        return False
    wanted = authorization.strip()
    return ("/" + wanted.strip("/")).rstrip("/") == ("/" + target_path.strip("/")).rstrip("/") and bool(
        target_path.strip("/"))


_KNOWN_METHODS = _WRITE_METHODS | _OTHER_OVERRIDE_WRITE_METHODS | {"GET", "HEAD", "POST", "OPTIONS", "TRACE"}


def _override_values(data: Any) -> List[str]:
    """Every HTTP method named by a method-override key (_method, X-HTTP-Method-Override) in ``data``."""
    found: List[str] = []
    stack: List[Tuple[Any, Optional[str]]] = [(data, None)]
    nodes = 0
    while stack and nodes <= _BODY_MAX_NODES:
        value, key = stack.pop()
        nodes += 1
        if isinstance(value, dict):
            stack.extend((child, _words(str(name))) for name, child in value.items())
        elif isinstance(value, list):
            stack.extend((child, key) for child in value)
        elif key in _BODY_METHOD_KEYS and isinstance(value, str) and value.strip().upper() in _KNOWN_METHODS:
            found.append(value.strip().upper())
    if stack:
        found.append("")  # more data than can be checked: refuse
    return found


_WRITE_OVERRIDE_REASON = ("Transport write policy blocked an authorized write whose query string or body overrides "
                          "its HTTP method; no request was sent")


def write_method_override_risk(method: str, url: str, data: Any = None) -> Optional[Dict[str, str]]:
    """Refuse a write whose query string or body asks the server to treat it as another method.

    A WriteAuthorization names one method; ``?_method=DELETE`` or ``{"_method": "DELETE"}`` on an
    authorized PATCH would make frameworks that honour overrides (Rack, Laravel, Symfony, Express
    method-override) run a DELETE. An override naming the request's own method is no override.
    A value that is no HTTP method ({"method": "card"}) is data.
    """
    try:
        verb = canonical_http_method(method)
        query = urlsplit(url).query
    except (InvalidHttpMethod, ValueError):
        return {"safety_reason": _WRITE_OVERRIDE_REASON, "safety_signal": "method_override"}
    pairs = [{name: value} for name, value in parse_qsl(query, keep_blank_values=True)] if query else []
    values = _override_values(pairs) + (_override_values(data) if data is not None else [])
    if any(value != verb for value in values):
        return {"safety_reason": _WRITE_OVERRIDE_REASON, "safety_signal": "method_override"}
    return None


def unparseable_request_risk() -> Dict[str, str]:
    """The refusal for a request URL that the read-only checks cannot parse."""
    return {"safety_reason": _AMBIGUOUS_PATH_REASON, "safety_signal": "path_ambiguity"}
