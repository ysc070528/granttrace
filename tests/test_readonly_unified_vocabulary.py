"""One side-effect vocabulary for GET, HEAD and POST, read the same way in every position (T-1 to T-6).

T-1  GET and HEAD read the base form of every POST vocabulary word as an action, plus archive,
     block, endsession and a few unambiguous lifecycle verbs; a following metadata noun makes a
     noun compound (sync-status, merge_requests), a following record noun (history, logs, list)
     only for words that do not take records as their object, and never for the clearing verbs
     (Clear state, purge-logs, rotate-logs).
T-2  An action word after a noun in a two- or three-word piece (session-logout, cache-purge) and
     the method part of a namespaced operationId (AuthController_logOut, Payments_Refund) count.
T-3  getOr<Action> and findAnd<Action> are compound writes for every vocabulary word.
T-4  Method overrides and namespaced actions read the same in query strings and bodies.
T-5  A GraphQL operationName is a label when the query document selects a query operation.
T-6  Single-case spellings follow the camelCase reading in both directions.
"""

from __future__ import annotations

import unittest
from urllib.parse import quote

import granttrace.scan_safety as scan_safety
from granttrace.scan_safety import (
    concrete_path_risk,
    concrete_request_risk,
    query_write_risk,
    read_only_body_risk,
    read_only_risk,
)

ORIGIN = "http://127.0.0.1:9"


def get(path: str = "/items/{id}", **metadata: str):
    return {"method": "GET", "path": path, **metadata}


class VocabularyUnificationTests(unittest.TestCase):
    """T-1: the GET vocabulary is the POST vocabulary in its base form."""

    def test_every_post_vocabulary_word_is_a_get_action_in_its_base_form(self) -> None:
        words = sorted(set(scan_safety._POST_ACTIONS) | set(scan_safety._SIDE_EFFECT_ACTIONS))
        self.assertGreaterEqual(len(words), 120)
        for word in words:
            for method in ("GET", "HEAD"):
                with self.subTest(word=word, method=method):
                    self.assertIsNotNone(concrete_path_risk(method, f"/items/{word}"))
                    self.assertIsNotNone(concrete_request_risk(method, f"{ORIGIN}/items/1001/{word}"))
                    self.assertIsNotNone(read_only_risk({"method": method, "path": "/items/{id}/" + word}))
                    self.assertIsNotNone(read_only_risk({"method": method, "path": "/items/{id}",
                                                         "operation_id": word + "Item"}))
            with self.subTest(word=word, spelling="separators and cases"):
                for piece in (f"{word}-item", f"{word}_item", word.upper(), word.capitalize(),
                              "%" + format(ord(word[0]), "02X") + word[1:]):
                    self.assertIsNotNone(concrete_path_risk("GET", "/items/" + piece), piece)

    def test_previously_missing_words_are_refused_end_to_end_shapes(self) -> None:
        for path in ("/topics/{id}/subscribe", "/users/{id}/follow", "/users/{id}/unfollow", "/features/{id}/toggle",
                     "/counters/{id}/increment", "/users/{id}/notify", "/repos/{id}/sync", "/cache/refresh",
                     "/carts/{id}/checkout", "/roles/{id}/grant", "/teams/{id}/invite", "/auth/login",
                     "/auth/sign-in", "/auth/log-in", "/docs/{id}/unshare", "/files/{id}/attach",
                     "/threads/{id}/mute", "/items/{id}/upsert", "/docs/{id}/archive", "/users/{id}/block",
                     "/connect/endsession", "/oauth/end_session", "/auth/end-session", "/jobs/{id}/pause",
                     "/accounts/{id}/suspend", "/apps/{id}/deploy", "/releases/{id}/rollback",
                     "/releases/{id}/roll-back", "/payments/{id}/capture", "/invoices/{id}/void",
                     "/alerts/{id}/acknowledge", "/notifications/{id}/dismiss", "/polls/{id}/vote",
                     "/groups/{id}/join", "/stacks/{id}/tear-down", "/users/{id}/opt-out", "/nodes/{id}/power-off"):
            with self.subTest(path=path):
                self.assertIsNotNone(read_only_risk(get(path)))
                self.assertIsNotNone(concrete_path_risk("GET", path.replace("{id}", "1001")))
        for operation_id in ("archiveDocument", "subscribeTopic", "blockUser", "endSession", "loginUser",
                             "followUser", "toggleFeature", "syncRepo", "getItemAndArchive"):
            with self.subTest(operation_id=operation_id):
                self.assertIsNotNone(read_only_risk(get(operation_id=operation_id)))
        for summary in ("Archive an order", "Subscribe the user to a topic", "Block the account", "End session",
                        "Ends the current session", "Follow a user", "Toggles the flag"):
            with self.subTest(summary=summary):
                self.assertIsNotNone(read_only_risk(get(summary=summary)))

    def test_clearing_verbs_never_form_a_noun_compound(self) -> None:
        for summary in ("Clear state", "Clear status", "Clear history", "Clear logs", "Clear results",
                        "Clear list", "Purge logs", "Rotate logs", "Flush records"):
            with self.subTest(summary=summary):
                self.assertIsNotNone(read_only_risk(get(summary=summary)))
        for path in ("/cache/clear-state", "/admin/purge-logs", "/admin/rotate-logs", "/cache/flush-status",
                     "/admin/archive-logs", "/data/sync-records", "/crm/merge-records"):
            with self.subTest(path=path):
                self.assertIsNotNone(read_only_risk(get(path)))
                self.assertIsNotNone(concrete_path_risk("GET", path))
        for operation_id in ("clearState", "clearStatus", "purgeLogs"):
            with self.subTest(operation_id=operation_id):
                self.assertIsNotNone(read_only_risk(get(operation_id=operation_id)))

    def test_noun_compounds_and_collections_stay_reads(self) -> None:
        for path in ("/docs/{id}/archive-status", "/archives", "/archives/{id}", "/repos/{id}/archive.zip",
                     "/repos/{id}/archive.tar.gz", "/blocks/{hash}", "/chain/block-height", "/chain/block-hash",
                     "/users/{id}/block-status", "/subscriptions/{id}", "/followers", "/users/{id}/following",
                     "/repos/{id}/sync-status", "/projects/{id}/merge_requests", "/projects/{id}/merge-requests/{iid}",
                     "/v1/checkout/sessions", "/v1/checkout/sessions/{id}", "/checkout-sessions/{id}",
                     "/users/{id}/login-history", "/auth/login-methods", "/config/logout-url",
                     "/projects/{id}/deploy_keys", "/display/refresh-rate",
                     "/crm/follow-ups", "/store/add-ons", "/oauth/grant-types", "/teams/{id}/invite-links",
                     "/docs/{id}/edit-history", "/changes", "/repos/{id}/change-log", "/run-history",
                     "/ban-list", "/runs/{id}/run-logs", "/games/{id}/kill-feed", "/maps/{id}/spawn-points",
                     "/reference/decline-codes", "/polls/{id}/vote-count", "/syncing", "/merges", "/votes"):
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(get(path)), path)
                self.assertIsNone(concrete_path_risk("GET", path.replace("{id}", "1001").replace("{iid}", "7")
                                                     .replace("{hash}", "00ab")), path)
        for operation_id in ("runHistory", "banList", "getJobAndRunHistory", "getArchiveStatus", "syncStatus",
                             "listMergeRequests", "loginHistory"):
            with self.subTest(operation_id=operation_id):
                self.assertIsNone(read_only_risk(get(operation_id=operation_id)))
        for summary in ("Get job status and run history", "Run artifacts", "Unlock requirements", "Run metrics",
                        "Refund breakdown", "Archive status", "Sync status", "Login history", "Merge requests"):
            with self.subTest(summary=summary):
                self.assertIsNone(read_only_risk(get(summary=summary)))
        self.assertIsNone(read_only_risk(get(description="Returns payment details. Refund requests must use "
                                                         "POST /refunds.")))

    def test_conservative_readings_are_pinned(self) -> None:
        # Ambiguous singular names stay refused (safe direction); see the documented false positives.
        # "refresh tokens" is also an imperative (it invalidates the tokens in use), so it stays refused.
        for path in ("/refund/{id}", "/run/{id}", "/checkout/{id}", "/images/{id}/rotate", "/tokens/verify",
                     "/config/retry-after", "/drop-zones", "/purge-schedule", "/flush-interval",
                     "/oauth/refresh-tokens"):
            with self.subTest(path=path):
                self.assertIsNotNone(read_only_risk(get(path)))


class LifecycleVerbTests(unittest.TestCase):
    """T-1 follow-up: unambiguous state-changing verbs outside the POST vocabulary."""

    VERBS = ("like", "ack", "expire", "lock", "claim", "consume", "dequeue", "regenerate", "reindex", "rebuild",
             "recalculate", "reprocess", "replay", "resubmit", "redeliver", "release", "promote", "demote", "kick",
             "evict", "quarantine", "erase", "nuke", "obliterate", "chargeback", "settle", "fulfill", "ship",
             "reopen", "finish", "halt", "freeze", "unfreeze")

    def test_each_is_refused_for_get_head_and_post(self) -> None:
        for verb in self.VERBS:
            with self.subTest(verb=verb):
                for method in ("GET", "HEAD", "POST"):
                    self.assertIsNotNone(concrete_path_risk(method, f"/items/1001/{verb}"), method)
                self.assertIsNotNone(read_only_risk(get("/items/{id}/" + verb)))
                self.assertIsNotNone(read_only_risk(get(operation_id=verb + "Item")))

    def test_their_collections_and_noun_compounds_stay_reads(self) -> None:
        for path in ("/posts/{id}/likes", "/locks", "/claims/{id}", "/releases/latest", "/repos/{id}/releases/{id}",
                     "/release-notes", "/apps/{id}/release-history", "/orders/{id}/shipping", "/shipments/{id}",
                     "/orders/{id}/ship-date", "/settlements/{id}", "/settle-date", "/replays/{id}",
                     "/accounts/{id}/freeze-status", "/lock-status", "/claim-history", "/fulfillment/{id}",
                     "/quarantine-list", "/expiration", "/chargebacks"):
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(get(path)), path)

    def test_erasing_verbs_never_form_a_noun_compound(self) -> None:
        for path in ("/data/erase-history", "/cache/nuke-state", "/records/obliterate-logs"):
            with self.subTest(path=path):
                self.assertIsNotNone(read_only_risk(get(path)))

    def test_common_read_nouns_are_not_vocabulary(self) -> None:
        # Not vocabulary words: also read nouns in common APIs (leave balances, a resume download, a
        # closing price, an end user, reverse geocoding, a complete list). Round three (R-1, maintainer
        # decision): in a path's action position (the last piece or the one before it) such a word is
        # refused unless the operation's metadata leads with a read and names it, so these documented
        # reads keep their read reading through their metadata, and are refused without it.
        for path, operation_id in (("/employees/{id}/leave", "getEmployeeLeave"),
                                   ("/candidates/{id}/resume", "getCandidateResume"),
                                   ("/quotes/{id}/close", "getQuoteClose"), ("/geocode/reverse", "reverseGeocode")):
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(get(path, operation_id=operation_id)), path)
                self.assertIsNotNone(read_only_risk(get(path)), path)
        self.assertIsNone(read_only_risk(get("/end-users/{id}")))
        self.assertIsNone(read_only_risk(get(summary="Complete list of users")))


class OperationalVerbTests(unittest.TestCase):
    """T-6 follow-up: false negatives of the round-two positive corpus (operations, moderation, messaging)."""

    VERBS = ("migrate", "escalate", "silence", "drain", "cordon", "uncordon", "exec", "broadcast", "upvote",
             "downvote", "copy", "fork", "poweroff")

    def test_each_is_refused(self) -> None:
        for verb in self.VERBS:
            with self.subTest(verb=verb):
                for method in ("GET", "HEAD", "POST"):
                    self.assertIsNotNone(concrete_path_risk(method, f"/items/1001/{verb}"), method)
                self.assertIsNotNone(read_only_risk(get(operation_id=verb + "Item")))
                self.assertIsNotNone(read_only_risk(get(summary=verb.capitalize() + " the item")))

    def test_marking_as_read_is_an_action(self) -> None:
        for path in ("/notifications/{id}/mark-read", "/notifications/mark-all-as-read", "/messages/{id}/mark_unread",
                     "/inbox/mark-as-read"):
            with self.subTest(path=path):
                self.assertIsNotNone(read_only_risk(get(path)))
        self.assertIsNotNone(read_only_risk(get(operation_id="markAsRead")))
        self.assertIsNotNone(read_only_risk(get(summary="Marks all notifications as read")))

    def test_their_collections_and_compounds_stay_reads(self) -> None:
        for path in ("/migrations", "/migrations/{id}/status", "/alerts/silences", "/repos/{id}/forks",
                     "/ads/{id}/ad-copy", "/nodes/{id}/drain-status", "/repos/{id}/fork-count",
                     "/notifications/unread-count", "/broadcasts/{id}"):
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(get(path)), path)

    def test_read_nouns_outside_the_vocabulary_stay_reads(self) -> None:
        # resolve (DNS resolution), scale, test, fire, star (GET /gists/{id}/star checks a star) and post
        # are also read nouns or read checks in common APIs, so they are not vocabulary words. Round three
        # (R-1, maintainer decision): in a path's action position they are refused unless the metadata
        # leads with a read and names the word, or names an object the word reads (resolveHostname);
        # these documented reads keep their read reading through their metadata.
        for path, metadata in (("/dns/resolve", {"operation_id": "resolveHostname"}),
                               ("/maps/{id}/scale", {"operation_id": "getMapScale"}),
                               ("/suites/{id}/test", {"summary": "Get the test of a suite"}),
                               ("/gists/{id}/star", {"summary": "Check if a gist is starred"}),
                               ("/blog/post/{id}", {"operation_id": "getBlogPost"})):
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(get(path, **metadata)), path)
                self.assertIsNotNone(read_only_risk(get(path)), path)
        self.assertIsNone(read_only_risk(get("/regions/{id}/fire-risk")))


class TrailingActionAndNamespaceTests(unittest.TestCase):
    """T-2 (P1-01): an action after a noun, and the method part of a namespaced operationId."""

    def test_resource_then_action_pieces_are_refused(self) -> None:
        for path in ("/api/v1/session-logout", "/api/v1/cache-purge", "/api/v1/key-rotate", "/api/v1/server-shutdown",
                     "/api/user-logout", "/api/account-delete", "/api/password_reset", "/api/jobs/nightly-run",
                     "/api/user/sessionLogout"):
            with self.subTest(path=path):
                self.assertIsNotNone(read_only_risk(get(path)))
                self.assertIsNotNone(concrete_path_risk("GET", path))
                self.assertIsNotNone(concrete_path_risk("POST", path))
        for operation_id in ("sessionLogout", "userLogout", "jobs_run", "payments_refund", "Payments_Refund",
                             "AuthController_logOut", "AuthController_logout", "AdminController_impersonateUser",
                             "BillingService.refundPayment", "billing::refundPayment", "Orders#cancel"):
            with self.subTest(operation_id=operation_id):
                self.assertIsNotNone(read_only_risk(get("/api/v1/session", operation_id=operation_id)))

    def test_noun_phrases_and_reads_ending_in_a_noun_stay_reads(self) -> None:
        # A noun homograph that heads a compound at its end is an entity, not the action (iOSRelease).
        for path in ("/apps/{id}/ios-release", "/catalog/price-change", "/kernels/security-patch",
                     "/users/{id}/account-lock", "/elections/{id}/final-vote"):
            with self.subTest(trailing_noun=path):
                self.assertIsNone(read_only_risk(get(path)), path)
        for path in ("/config/logout-url", "/api/dry-run", "/api/test-run", "/settings/auto-update",
                     "/items/last-update", "/jobs/latest-run", "/jobs/next-run", "/orders/{id}/refund-status",
                     "/how-to-guides", "/api/v1/users", "/api/v1/session"):
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(get(path)), path)
        for operation_id in ("getLogoutUrl", "get_logout_url", "Users_GetLogoutUrl", "Orders_RefundStatus",
                             "Refunds_List", "Payments_Get", "UsersController_findOne", "v1.users.list"):
            with self.subTest(operation_id=operation_id):
                self.assertIsNone(read_only_risk(get(operation_id=operation_id)), operation_id)


class CompoundActionTests(unittest.TestCase):
    """T-3 (P1-02): a read action does not make a compound with any vocabulary write read-only."""

    def test_get_or_and_find_and_compounds_are_refused(self) -> None:
        for operation_id in ("getOrRedeemVoucher", "getOrRunJob", "findOrImpersonateUser", "getOrAcceptInvite",
                             "getOrLogout", "getOrLogOut", "getOrPurge", "fetchOrSubscribe", "findAndArchive",
                             "getAndFollow", "lookupOrRegister", "getOrCheckout", "get_or_redeem", "GET_OR_SYNC"):
            with self.subTest(operation_id=operation_id):
                self.assertIsNotNone(read_only_risk(get(operation_id=operation_id)))
                self.assertIsNotNone(read_only_risk({"method": "POST", "path": "/items/search",
                                                     "operation_id": operation_id}))
                # The single-case spelling agrees with the camelCase one.
                self.assertIsNotNone(read_only_risk(get(operation_id=operation_id.lower())))

    def test_ordinary_or_compounds_stay_reads(self) -> None:
        for operation_id in ("getOrDefault", "getOrElseThrow", "findOrFail", "getOrNull", "getAndCount",
                             "findOneOrFail", "listOrSearch"):
            with self.subTest(operation_id=operation_id):
                self.assertIsNone(read_only_risk(get(operation_id=operation_id)))


class OverrideAndNamespacedActionTests(unittest.TestCase):
    """T-4 (P1-04, R104-03): one reading of method overrides and namespaced actions."""

    def test_a_query_override_to_any_method_but_get_or_head_is_refused(self) -> None:
        for query in ("_method=POST", "_method=post", "X-HTTP-Method-Override=POST", "_method=PUT",
                      "_method=DELETE", "_method=PATCH"):
            with self.subTest(query=query):
                self.assertIsNotNone(query_write_risk(f"{ORIGIN}/api?{query}"))
        for query in ("_method=GET", "_method=HEAD", "method=card", "page=2"):
            with self.subTest(query=query):
                self.assertIsNone(query_write_risk(f"{ORIGIN}/api?{query}"))

    def test_namespaced_actions_name_their_write(self) -> None:
        for value in ("user.log_out", "node.shut_down", "user.sign_out", "jobs:run", "pipeline.run", "job.rerun",
                      "force_run", "tasks/run-now", "orders.archive", "users:follow", "session.end_session"):
            with self.subTest(value=value):
                self.assertIsNotNone(query_write_risk(f"{ORIGIN}/x?action={quote(value)}"))
                self.assertIsNotNone(read_only_body_risk({"action": value}))
        for value in ("dry-run", "dry_run", "dryRun", "test-run", "trial_run", "runs.list", "running",
                      "list", "search", "reports.export_status"):
            with self.subTest(value=value):
                self.assertIsNone(query_write_risk(f"{ORIGIN}/x?mode={quote(value)}"))
                self.assertIsNone(read_only_body_risk({"mode": value}))


class GraphQLOperationTests(unittest.TestCase):
    """T-5 (P0-02): the operation type of the selected operation decides, not the operation name."""

    def test_named_query_operations_are_reads(self) -> None:
        for name, document in (("GetRefund", "query GetRefund { refund(id: 1) { id amount } }"),
                               ("GetUserBan", "query GetUserBan($id: ID!) { userBan(id: $id) { reason } }"),
                               ("GetJobRun", "query GetJobRun { jobRun { id } }"),
                               ("RefundHistory", "# history\nquery RefundHistory { refunds { id } }")):
            with self.subTest(name=name):
                self.assertIsNone(read_only_body_risk({"operationName": name, "query": document}))

    def test_an_operation_name_alone_or_a_mutation_is_not_proof(self) -> None:
        for body in ({"operationName": "GetRefund"},
                     {"operationName": "GetRefund", "extensions": {"persistedQuery": {"sha256Hash": "ab"}}},
                     {"operationName": "RefundPayment", "query": "mutation RefundPayment { refund(id: 1) { id } }"},
                     {"operationName": "GetRefund", "query": "query Other { refund { id } }"},
                     {"operationName": "GetRefund", "query": "query GetRefund { a } mutation Pay { b }"},
                     {"operationName": "GetRefund", "query": "{ refund { id } }"}):
            with self.subTest(body=body):
                self.assertIsNotNone(read_only_body_risk(body))


class SingleCaseAgreementTests(unittest.TestCase):
    """T-6 (IND-04 residuals): the single-case reading agrees with the camelCase reading."""

    def test_verb_and_an_object_that_looks_like_a_suffix_are_split(self) -> None:
        for value in ("updateage", "deleteship", "resetage", "createship", "deletely", "archiveall",
                      "subscribeall"):
            with self.subTest(value=value):
                self.assertIsNotNone(concrete_path_risk("GET", "/reports/" + value))

    def test_an_inflected_verb_followed_by_a_noun_is_read_as_camel_case(self) -> None:
        for value, camel in (("clearinghouse", "clearingHouse"), ("importantnotes", "importantNotes"),
                             ("acceptancetests", "acceptanceTests")):
            with self.subTest(value=value):
                self.assertIsNone(concrete_path_risk("GET", "/reports/" + camel))
                self.assertIsNone(concrete_path_risk("GET", "/reports/" + value))
        # The inflected reading keeps strict forms refused, as their camelCase spelling is.
        for value in ("updatesfeed", "deletingall", "submittingorder"):
            with self.subTest(strict=value):
                self.assertIsNotNone(concrete_path_risk("GET", "/reports/" + value))

    def test_a_d_or_ed_split_is_not_guessed(self) -> None:
        # deletedocument is "delete document", not "deleted ocument": without a dictionary a -d/-ed
        # split cannot be told apart from a verb and its object, so these single-case adjective
        # compounds stay refused (documented false positives); their camelCase spelling is read.
        for value in ("deletedocument", "createdraft", "deletedevice", "updatedetails", "deletedata"):
            with self.subTest(verb_and_object=value):
                self.assertIsNotNone(concrete_path_risk("GET", "/reports/" + value))
        for value, camel in (("deleteditems", "deletedItems"), ("confirmedorders", "confirmedOrders"),
                             ("disabledusers", "disabledUsers"), ("publishedposts", "publishedPosts")):
            with self.subTest(conservative=value):
                self.assertIsNotNone(concrete_path_risk("GET", "/reports/" + value))
                self.assertIsNone(concrete_path_risk("GET", "/reports/" + camel))


if __name__ == "__main__":
    unittest.main()
