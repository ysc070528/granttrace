"""After a verb that ends, pauses, extends or takes over a session, "session" is its object.

A side-effect word followed by a noun such as "status" or "session" is read as a noun compound
that names data (refund-status, checkout-sessions). For the verbs in _SESSION_OBJECT_ACTIONS the
session is what they act on, so logout-session, kill-sessions and refreshSession name the action,
in an operationId and in a path. Before this rule GET /auth/logout-session documented as
getLogoutSession was READ and sent by default.
"""

from __future__ import annotations

import unittest
from typing import Dict, List

from granttrace import scan_safety
from granttrace.scan_safety import read_decision, read_only_risk


def _spellings(base: str, noun: str) -> List[str]:
    words = base.split() + [noun]
    return ["-".join(words), "_".join(words), words[0] + "".join(word.title() for word in words[1:])]


def _get(path: str = "/api/items/{id}", operation_id: str = "") -> Dict[str, str]:
    return {"method": "GET", "path": path, "operation_id": operation_id}


class SessionObjectActionTests(unittest.TestCase):
    def test_every_session_action_is_a_side_effect_word(self) -> None:
        self.assertLessEqual(scan_safety._SESSION_OBJECT_ACTIONS, scan_safety._SIDE_EFFECT_BASE)

    def test_session_action_in_an_operation_id_is_a_write(self) -> None:
        for base in sorted(scan_safety._SESSION_OBJECT_ACTIONS):
            for noun in ("session", "sessions"):
                for operation_id in _spellings(base, noun):
                    with self.subTest(operation_id=operation_id):
                        risk = read_only_risk(_get(operation_id=operation_id))
                        self.assertIsNotNone(risk)
                        self.assertEqual("operation_id", risk["safety_signal"])

    def test_session_action_in_a_path_is_refused_whatever_the_metadata_says(self) -> None:
        for base in sorted(scan_safety._SESSION_OBJECT_ACTIONS):
            segment = "-".join(base.split() + ["session"])
            endpoint = _get(path=f"/auth/sessions/{{id}}/{segment}", operation_id="getSession")
            with self.subTest(path=endpoint["path"]):
                decision = read_decision(endpoint, authorized=True, blanket=True)
                self.assertEqual("WRITE", decision["risk_class"])
                self.assertTrue(decision["hard"])
                self.assertFalse(decision["allowed"])

    def test_logout_session_documented_as_a_read_is_refused(self) -> None:
        decision = read_decision(_get(path="/auth/logout-session", operation_id="getLogoutSession"))
        self.assertEqual("WRITE", decision["risk_class"])
        self.assertFalse(decision["allowed"])

    def test_session_noun_compounds_stay_reads(self) -> None:
        reads = [
            ("/v1/checkout/sessions", "GetCheckoutSessions"),  # Stripe
            ("/users/{id}/login-sessions", "listLoginSessions"),
            ("/users/{id}/signin-sessions", "listSigninSessions"),
            ("/auth/logout-url", "getLogoutUrl"),
            ("/sessions/{id}/refresh-status", "getRefreshStatus"),
            ("/sessions/{id}/lock-status", "getLockStatus"),
        ]
        for path, operation_id in reads:
            with self.subTest(path=path):
                self.assertEqual("READ", read_decision(_get(path=path, operation_id=operation_id))["risk_class"])
        for operation_id in ("checkout-sessions", "login-sessions", "signin-sessions", "join-session"):
            with self.subTest(operation_id=operation_id):
                self.assertIsNone(read_only_risk(_get(operation_id=operation_id)))


if __name__ == "__main__":
    unittest.main()
