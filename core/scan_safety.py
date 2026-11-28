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
from typing import Any, Dict, List, Optional, Tuple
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
                or any(part.split(";", 1)[0] in {".", ".."} for part in decoded.split("/"))):
            ambiguous = True
    if not ambiguous:
        return query_write_risk(url)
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
# form names the action (/payments/{id}/refund, purgeCache); for GET and HEAD a following metadata
# word marks a noun compound (refund-status, runDetails). In prose they name the operation's own
# action only in an imperative or third-person clause with an object. A declared read-only POST
# refuses them as well. Base forms only.
_SIDE_EFFECT_ACTIONS = (
    "refund", "redeem", "renew", "purge", "clear", "drop", "destroy", "logout", "logoff", "signout", "signoff",
    "unsubscribe", "confirm", "verify", "resend", "retry", "kill", "ban", "unban", "unblock", "unlock",
    "rotate", "accept", "decline", "impersonate", "truncate", "flush", "wipe", "run", "rerun", "reboot",
    "restart", "shutdown", "abort", "unarchive", "unlink", "unregister", "deregister",
    "ensure", "provision", "spawn", "materialize", "materialise",
)
# Two-word spellings of the same actions: log-out, log_out, logOut, sign-out, shutDown.
_SIDE_EFFECT_PHRASES = {"log out": "logs out", "log off": "logs off", "sign out": "signs out",
                        "sign off": "signs off", "shut down": "shuts down"}
# Verbs whose -ing form doubles the final consonant (running, banning, dropping, shutting).
_DOUBLED_FINAL = frozenset({"reset", "submit", "stop", "transfer", "drop", "ban", "unban", "run", "rerun", "shut",
                            "cancel"})
# A side-effect word followed by one of these in a GET/HEAD identifier or summary is a noun
# compound that names data about the action: refund-status, runDetails, "Retry policy".
# "history", "logs", "list" and "records" are not here: "clear history" is an action.
_NOUN_FOLLOWERS = (
    "status", "statuses", "state", "states", "detail", "details", "info", "information", "summary", "summaries",
    "count", "counts", "id", "ids", "metadata", "policy", "policies", "reason", "reasons", "type", "types",
    "amount", "amounts", "eligibility", "date", "dates", "time", "times", "window", "windows", "rule", "rules",
    "config", "configuration", "options", "limit", "limits", "quota", "quotas", "attempt", "attempts",
)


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
_SIDE_EFFECT_THIRD = frozenset(_third_person(_SIDE_EFFECT_ACTIONS)) | frozenset(_SIDE_EFFECT_PHRASES.values())
_SIDE_EFFECT_ING = frozenset(
    {(verb[:-1] if verb.endswith("e") else verb) + "ing" for verb in _SIDE_EFFECT_ACTIONS}
    | {verb + verb[-1] + "ing" for verb in _SIDE_EFFECT_ACTIONS if verb in _DOUBLED_FINAL}
    | {"logging out", "logging off", "signing out", "signing off", "shutting down"}
)
_NOUN_FOLLOWER_SET = frozenset(_NOUN_FOLLOWERS)
# The one intended relaxation of the POST identifier rules: a declared read-only POST on a
# collection whose name is the plural of a POST vocabulary word (POST /refunds/search). It applies
# only to a whole path piece; an operationId keeps main's rule (refundsAndSearch is refused), and
# every other form main refused stays refused (accepts, confirms, purges, logouts...).
_POST_COLLECTION_PLURALS = frozenset({"refunds", "bans", "unlocks", "kills", "declines", "drops", "retries"})

# A single-case word that starts with an action verb continues as an inflection or derivation of
# that verb (deleted, publishers, cancellations, enablement), or as the verb's object run together
# with it (deleteall, createreport). Only these suffixes, alone or after a doubled final consonant,
# make one word with the verb.
_INFLECTION_SUFFIXES = frozenset({
    "s", "es", "d", "ed", "r", "er", "ers", "rs", "or", "ors", "ing", "ings", "ion", "ions", "ation", "ations",
    "ment", "ments", "able", "ables", "ible", "al", "als", "ance", "ances", "ence", "ences", "ee", "ees", "ive",
    "ives", "ory", "ories", "ure", "ures", "ant", "ants", "ent", "ents", "ity", "ities", "ly", "less", "ful",
    "ness", "ship", "age", "ages", "ist", "ists", "ism", "y", "ies", "ied", "ier", "iers", "ary", "aries",
})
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
    + _alternation(set(_ADJACENT_WRITE_VERBS))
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

    def __init__(self, verbs: Any, writes: Any, followers: bool) -> None:
        long_verbs = {verb for verb in verbs if len(verb) >= _SINGLE_CASE_MIN_VERB and " " not in verb}
        self._verbs = re.compile(r"(?:" + "|".join(sorted(long_verbs, key=lambda word: (-len(word), word))) + r")")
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
            return ""
        verb = match.group(0)
        rest = first[len(verb):]
        if not rest or _inflection(verb, rest):
            return ""
        if verb in self._side_effects and rest in _NOUN_FOLLOWER_SET:
            return ""  # refundstatus reads as refundStatus: a noun compound for GET and HEAD.
        boundaries = _case_boundaries(raw, first)
        if boundaries and len(verb) not in boundaries:
            return ""
        return "action"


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
        followers = "" if post else r"(?!\s+" + _alternation(set(_NOUN_FOLLOWERS)) + r")"
        side_base = _alternation(set(_SIDE_EFFECT_BASE))
        side_inflected = _alternation(set(_SIDE_EFFECT_THIRD | _SIDE_EFFECT_ING))
        side_any = _alternation(set(_SIDE_EFFECT_BASE | _SIDE_EFFECT_THIRD | _SIDE_EFFECT_ING))
        determiner = _alternation(set(_CLAUSE_DETERMINERS))
        # Identifiers and paths: the base form leads (/payments/{id}/refund, purgeCache, log-out).
        self.side_effect = re.compile(r"^" + side_base + followers, re.IGNORECASE)
        # "getItemAndRefund", "Returns the token and rotates its secret".
        self.side_conjoined = re.compile(
            r"\b(?:and|then|also)\s+(?:it\s+)?(?:" + side_base + followers + r"|" + side_inflected + r"\s+"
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
            + r"|^" + side_base + followers + r"\s+\w"
            + r"|^" + side_inflected + r"\s+" + determiner
            + r"|^" + subject + r"?(?:[a-z]+ly\s+){1,2}" + side_any + r"\s+" + determiner,
            re.IGNORECASE,
        )
        run_verbs = set(verbs) | set(_SIDE_EFFECT_ACTIONS) | (set(_POST_IDENTIFIER_ACTIONS) if post else set())
        writes = set(_COMPOUND_WRITE_VERBS) | set(_ADJACENT_WRITE_VERBS) | set(verbs) | set(_SIDE_EFFECT_ACTIONS)
        self.single_case = _SingleCaseWords(run_verbs, writes, followers=not post)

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
        if self.leading.search(words) or self.side_effect.search(words):
            return "action"
        # An ASCII piece without upper-case letters reads the same both ways.
        routed = words if raw.isascii() and raw == raw.lower() else _routed_words(raw)
        if routed != words and (self.leading.search(routed) or self.side_effect.search(routed)):
            return "action"
        return self.single_case(raw, words, routed)

    def names_action(self, clause: str) -> bool:
        """Whether one prose clause (already read as words) names the operation's own action."""
        return bool((self.description.search(clause) and not self.informational.search(clause))
                    or self.adverbial.search(clause) or self.conjoined.search(clause)
                    or self.side_description.search(clause) or self.side_conjoined.search(clause))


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


def _mutation_signal(endpoint: Dict[str, Any], patterns: _ActionPatterns, post: bool = False) -> Tuple[str, str]:
    """The metadata field that names a write, and the rule: "action" or "compound"."""
    raw_identifier = endpoint.get("operation_id", "")
    identifier = _words(raw_identifier)
    identifier_kind = patterns.classify(raw_identifier)
    if identifier_kind == "action" or patterns.conjoined.search(identifier) or (
            patterns.side_conjoined.search(identifier)) or (post and _POST_IDENTIFIER_LEADING.search(identifier)):
        return "operation_id", "action"
    if identifier_kind == "compound" or _COMPOUND_WRITE.search(identifier):
        return "operation_id", "compound"
    path = str(endpoint.get("path", ""))
    # Object placeholders are data, not action names.
    path = re.sub(r"\{[^}]*\}", "", path)
    parts = path.split("/")
    segments = [_words(part) for part in parts]
    kinds = [patterns.classify(part, words, piece=True) for part, words in zip(parts, segments)]
    if "action" in kinds or any(post and _POST_IDENTIFIER_LEADING.search(words) for words in segments):
        return "path", "action"
    if "compound" in kinds or any(_COMPOUND_WRITE.search(words) for words in segments):
        return "path", "compound"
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
                                     | set(_SIDE_EFFECT_ACTIONS), followers=False)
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
    for piece in _BODY_PIECE.findall(_visible(value)):
        piece_words = _words(piece)
        routed = piece_words if piece.isascii() and piece == piece.lower() else _routed_words(piece)
        if _BODY_SINGLE_CASE(piece, piece_words, routed):
            return True
    return False


def _flag_asks_for_write(key: str, value: Any) -> bool:
    words = key.split()
    while len(words) > 1 and words[0] in _BODY_FLAG_PREFIXES:
        words = words[1:]
    if not words or words[0] not in _BODY_FLAG_VERBS:
        return False
    if len(words) > 1 and words[-1] in _BODY_FIELD_SUFFIXES:
        return False  # A data field such as create_by or delete_flag.
    return _body_value_is(value, _EXPLICIT_TRUE_VALUES if words[0] in _BODY_FLAG_NOUNS else _TRUE_VALUES)


def _body_write_kind(body: Any) -> Optional[str]:
    """The kind of write a request body or query asks for, or None. Keys and values are never returned."""
    stack: List[Tuple[Any, Optional[str]]] = [(body, None)]
    nodes = 0
    while stack:
        value, key = stack.pop()
        nodes += 1
        if nodes > _BODY_MAX_NODES:
            return "more data than can be checked"
        if isinstance(value, dict):
            stack.extend((child, _words(str(name))) for name, child in value.items())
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
    kind = _body_write_kind([{name: value} for name, value in parse_qsl(query, keep_blank_values=True)])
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


def concrete_path_risk(method: str, path: str) -> Optional[Dict[str, str]]:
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
    """
    try:
        verb = canonical_http_method(method)
    except InvalidHttpMethod:
        return invalid_method_risk()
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
        raw_pieces = [piece for part in candidate.split("/") for piece in part.split(";")]
        # Each piece is read as words, in the router's single case and, when written in one
        # case, as its camelCase spelling (_ActionPatterns.classify).
        pieces = [_words(piece) for piece in raw_pieces]
        kinds = [patterns.classify(piece, words, piece=True) for piece, words in zip(raw_pieces, pieces)]
        if "action" in kinds:
            return {"safety_reason": reason, "safety_signal": "path"}
        if "compound" in kinds or any(_COMPOUND_WRITE.search(words) for words in pieces):
            return {"safety_reason": compound, "safety_signal": "path"}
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


def concrete_request_risk(method: str, url: str, base_url: str = "") -> Optional[Dict[str, str]]:
    """The specification-free read-only check of one concrete request URL.

    This is the base read-only policy: it depends on nothing but its arguments,
    so it holds however an auditor or a transport is configured or extended.
    The method must be a single valid method token (see canonical_http_method);
    any other spelling is refused. GET, HEAD and POST are the methods the
    auditor reads with. The whole URL is checked for routing ambiguity first,
    then the path below ``base_url`` for state-changing segments. A URL that
    cannot be parsed is refused rather than passed: a check that cannot run
    must not let the request leave. Other valid methods (the separately gated
    PATCH/PUT writes, for example) are left to their callers.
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
        return read_path_risk(url) or concrete_path_risk(verb, relative_request_path(url, base_url))
    except (AttributeError, TypeError, ValueError):
        return unparseable_request_risk()


def unparseable_request_risk() -> Dict[str, str]:
    """The refusal for a request URL that the read-only checks cannot parse."""
    return {"safety_reason": _AMBIGUOUS_PATH_REASON, "safety_signal": "path_ambiguity"}
