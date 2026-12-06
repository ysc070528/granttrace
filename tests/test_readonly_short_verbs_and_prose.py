"""Short verbs run together with their object (R-2), actions inside longer pieces and in prose (R-3).

R-2  A word written in one case that is a short vocabulary verb (four letters or fewer) followed
     exactly by an object from a closed list (all, job, invoice, user, cache...) is that verb and
     its object: payinvoice, runjob, dropall, stopall. A short verb followed by anything else is
     an ordinary word: payload, runtime, address, stopwatch, runbook, dropdown, lockfile.
R-3  In a path piece of three or more words, an action after an action modifier (bulk, mass, batch,
     do, force) or before an object from that closed list is the piece's action
     (bulk-delete-users, do-refund-now), unless a read action, a test or timing word comes first or
     a metadata noun ends the piece (get-user-logout-url, user-delete-requests, pre-delete-hooks).
     In prose: a manner adverb before a verb with a bare object ("Permanently deletes jobs older
     than 30 days"), a clearing verb in the third person with any object ("Purges cached
     entries"), a one-word imperative title ("Logout"), a short noun-then-action title ("Session
     logout"), a modifier before an action ("Force logout of all users") and a destructive noun
     before "of" ("Deletion of stale sessions"). Reading the state, history, link or
     configuration of an action stays a read.
"""

from __future__ import annotations

import unittest
from typing import Any, Dict

from granttrace.scan_safety import concrete_path_risk, read_only_risk


def ep(path: str = "/api/items/{id}", summary: str = "", operation_id: str = "getItem",
       method: str = "GET") -> Dict[str, Any]:
    return {"method": method, "path": path, "operation_id": operation_id, "summary": summary, "description": ""}


SHORT_WRITES = ("payinvoice", "runjob", "dropall", "stopall", "killall", "adduser", "addusers", "sendmessage",
                "syncnow", "initdb", "lockall", "muteall", "payall", "runall", "runjobs", "PAYINVOICE", "StopAll")
SHORT_READS = ("payload", "payloads", "payroll", "runtime", "runtimes", "address", "addresses", "stopwatch",
               "runbook", "dropdown", "lockfile", "banner", "addons", "savepoint", "sendgrid", "kickoff",
               "killswitch", "copyright", "editor", "editorial", "execution", "movement", "shipment", "shipments",
               "signature", "voters", "likes", "joinable", "runner", "runners", "syncthing")

MEDIAL_WRITES = ("/api/admin/bulk-delete-users", "/api/users/{id}/do-refund-now", "/api/admin/mass-purge-caches",
                 "/api/jobs/batch-cancel-all", "/api/v1/user-delete-all", "/api/admin/bulk_disable_accounts")
MEDIAL_READS = ("/api/users/get-user-logout-url", "/api/x/user-logout-history", "/api/x/session-logout-url",
                "/api/x/last-update-time", "/api/x/pre-delete-hooks", "/api/x/user-delete-requests",
                "/api/x/test-run-results", "/api/x/price-change-history", "/api/x/dry-run-report",
                "/api/x/auto-update-settings", "/api/x/password-reset-tokens", "/api/x/bulk-delete-status")

PROSE_WRITES = ("Permanently deletes jobs older than 30 days", "Purges cached entries", "Logout", "Shutdown",
                "Log out", "Session logout", "Cache purge", "Force logout of all users", "Bulk delete of user accounts",
                "Deletion of stale sessions", "Irreversibly wipes user data", "Flushes queued messages",
                "Removal of expired tokens", "Mass purge of caches", "Immediately revokes keys")
PROSE_READS = ("Returns the logout URL", "Gets refund status", "Lists purge history", "Shows whether the account is closed",
               "Check if user can logout", "Logout URL for the session", "Refund policy", "Deleted items",
               "Returns deleted items", "History of deletions", "Returns whether the cache was purged",
               "Weekly updates for the team", "Daily transfers summary", "Refunds for a payment",
               "Refunds issued last month", "Run", "Refund", "Price change", "Dry run", "Last update",
               "Deletion status of a job", "Bulk delete status", "Deletion requests for the account",
               "Permanently stored records", "Automatically generated report", "Job run", "Payment refund details",
               "Ban", "Kill", "Unlock")


class ShortVerbTests(unittest.TestCase):
    def test_a_short_verb_and_its_object_run_together_are_refused(self) -> None:
        for word in SHORT_WRITES:
            with self.subTest(word=word):
                for method in ("GET", "HEAD", "POST"):
                    self.assertIsNotNone(concrete_path_risk(method, "/api/x/" + word))
                self.assertIsNotNone(read_only_risk(ep("/api/x/" + word)))
                self.assertIsNotNone(read_only_risk(ep(operation_id=word)))

    def test_words_that_begin_with_a_short_verb_stay_reads(self) -> None:
        for word in SHORT_READS:
            with self.subTest(word=word):
                self.assertIsNone(concrete_path_risk("GET", "/api/x/" + word))
                self.assertIsNone(read_only_risk(ep("/api/x/" + word)))


class LongPieceTests(unittest.TestCase):
    def test_an_action_inside_a_longer_piece_is_refused(self) -> None:
        for path in MEDIAL_WRITES:
            with self.subTest(path=path):
                self.assertIsNotNone(read_only_risk(ep(path)))
                self.assertIsNotNone(concrete_path_risk("GET", path.replace("{id}", "1001")))

    def test_reading_about_an_action_stays_a_read(self) -> None:
        for path in MEDIAL_READS:
            with self.subTest(path=path):
                self.assertIsNone(read_only_risk(ep(path)))
                self.assertIsNone(concrete_path_risk("GET", path))


class ProseTests(unittest.TestCase):
    def test_explicit_write_prose_is_refused(self) -> None:
        for summary in PROSE_WRITES:
            with self.subTest(summary=summary):
                self.assertIsNotNone(read_only_risk(ep(summary=summary)))
                self.assertIsNotNone(read_only_risk(ep(summary=summary, method="POST", path="/api/search")))

    def test_prose_about_state_history_links_or_configuration_stays_a_read(self) -> None:
        for summary in PROSE_READS:
            with self.subTest(summary=summary):
                self.assertIsNone(read_only_risk(ep(summary=summary)))


if __name__ == "__main__":
    unittest.main()
