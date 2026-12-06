"""GET and HEAD recognise charging, paying out and opening as actions, without refusing their read nouns.

``charge`` and ``payout`` move money like ``refund``: the base form names the action in a path piece,
an identifier or an imperative or third-person summary, and the plural (/charges, /payouts) or a
noun compound (charge-status, payout_details) stays a read, as for ``refund``. ``open`` is an action
homograph like ``close``: with an object it acts on (openTicket, "Open the ticket") it is an action;
with a plural object it is the adjective (openTrades, openOrders, "Open tickets for an account") and
with an object it reads (open-price, opening hours, openapi) it is a read; alone at the end of a path
it needs read evidence that names it.

An action switch in a query string or a declared read-only POST body (?action=openTicket,
{"op": "closeAccount"}) reads the same way: a homograph with an object it acts on names a write,
while a state filter (?mode=open, ?status=closed) or an object it reads (?action=openOrders) does not.
"""

from __future__ import annotations

import unittest
from typing import Any, Dict, Optional

import granttrace.scan_safety as ss

BASE = "https://api.example.test"


def operation(path: str, operation_id: Optional[str] = None, summary: Optional[str] = None,
              method: str = "GET", description: Optional[str] = None) -> Dict[str, Any]:
    endpoint: Dict[str, Any] = {"method": method, "path": path}
    if description is not None:
        endpoint["description"] = description
    if operation_id is not None:
        endpoint["operation_id"] = operation_id
    if summary is not None:
        endpoint["summary"] = summary
    return endpoint


class ConcretePathTests(unittest.TestCase):
    """The transport's base policy on concrete GET requests (the original review's F1 position)."""

    def refused(self, path: str) -> bool:
        return ss.concrete_request_risk("GET", BASE + path, BASE) is not None

    def test_actions_after_an_identifier_are_refused(self) -> None:
        for path in ("/orders/1001/charge", "/orders/1001/payout", "/orders/1001/open",
                     "/payments/p1/charge", "/accounts/acct_1/payout", "/tickets/42/open",
                     "/cards/1/charge-now", "/accounts/1/payout-all", "/tickets/42/open-ticket"):
            with self.subTest(path=path):
                self.assertTrue(self.refused(path))

    def test_read_nouns_are_sent(self) -> None:
        for path in ("/v1/charges", "/v1/charges/ch_123", "/v1/charges/search", "/v1/payouts",
                     "/v1/payouts/po_123", "/v1/charges/ch_123/refunds", "/accounts/1/charge-status",
                     "/accounts/1/payout_details", "/accounts/1/openTrades", "/api/v3/openOrders",
                     "/accounts/1/open-positions", "/markets/BTC/open-price", "/stores/1/opening-hours",
                     "/openapi.json", "/v1/payment_methods/pm_1/charges"):
            with self.subTest(path=path):
                self.assertFalse(self.refused(path))


class OperationTests(unittest.TestCase):
    """Read classification of documented operations: identifiers and summaries."""

    def risk_class(self, endpoint: Dict[str, Any]) -> str:
        return ss.classify_read_operation(endpoint)["risk_class"]

    def test_actions_are_write(self) -> None:
        cases = [
            operation("/payments/{id}/charge", "getPaymentCharge"),
            operation("/payments/{id}", "getPayment", "Charge the payment method"),
            operation("/payments/{id}", "getPayment", "Charges the card on file"),
            operation("/cards/{id}", "chargeCard"),
            operation("/accounts/{id}/payout", "getAccountPayout"),
            operation("/accounts/{id}", "payoutAccount"),
            operation("/accounts/{id}", "getAccount", "Pays out the available balance"),
            operation("/tickets/{id}/open", "getTicket"),
            operation("/tickets/{id}", "openTicket"),
            operation("/tickets/{id}", "getTicket", "Open the ticket"),
            operation("/tickets/{id}", "getTicket", "Opens the ticket for the customer"),
            operation("/tickets", "getTickets", "Opens all tickets"),
            operation("/tickets", "getTickets", "Opens tickets"),
            operation("/tickets", "getTickets", "Opens tickets for the account"),
            operation("/tickets", "getTickets", "Open all tickets"),
            operation("/tickets", "getTickets", "Open the tickets"),
            operation("/tickets", "getTickets", "Automatically open tickets"),
            operation("/tickets/open", "getTickets", "Open all tickets"),
        ]
        for endpoint in cases:
            with self.subTest(endpoint=endpoint):
                self.assertEqual(self.risk_class(endpoint), "WRITE")

    def test_reads_stay_read(self) -> None:
        cases = [
            operation("/v1/charges", "GetCharges", "List all charges"),
            operation("/v1/charges/{charge}", "GetChargesCharge", "Retrieve a charge"),
            operation("/v1/payouts/{payout}", "GetPayoutsPayout", "Retrieve a payout"),
            operation("/accounts/{id}/charge-status", "getChargeStatus"),
            operation("/accounts/{id}/payouts", "listPayouts", "Lists payouts for the account"),
            operation("/accounts/{id}/openTrades", "listOpenTrades", "List open trades"),
            operation("/api/v3/openOrders", "getOpenOrders", "Current open orders"),
            operation("/tickets", "listOpenTickets", "Open tickets for the account"),
            operation("/stores/{id}/open", "getStoreOpen", "Check whether the store is open"),
            operation("/markets/{id}/open-price", "getOpenPrice"),
            operation("/openapi.json", "getOpenApiDocument"),
            # A singular resource named after the noun, cleared by read evidence (as /refund/{id} is).
            operation("/charge/{id}", "getCharge"),
            operation("/payout/{id}", "getPayout"),
            # A one-word title is the noun, not an imperative.
            operation("/v1/charges/{charge}", "GetChargesCharge", "Charge"),
            operation("/v1/payouts/{payout}", "GetPayoutsPayout", "Payout"),
            # "open" with an object it reads clears the bare homograph at the end of the path.
            operation("/markets/{id}/open", "openPrice"),
            operation("/markets/{id}/open", "getMarket", "Open interest for the market"),
            # "payouts" is the plural noun in prose, never a coordinated third-person verb.
            operation("/v1/payouts", "GetPayouts", "List all payouts",
                      description="Returns a list of existing payouts sent to third-party bank accounts or payouts "
                                  "that Stripe sent to you."),
        ]
        for endpoint in cases:
            with self.subTest(endpoint=endpoint):
                self.assertEqual(self.risk_class(endpoint), "READ")

    def test_declared_read_only_post_on_the_plural_collections_is_allowed(self) -> None:
        for path in ("/charges/search", "/payouts/search"):
            with self.subTest(path=path):
                endpoint = operation(path, "searchCharges" if "charges" in path else "searchPayouts", method="POST")
                self.assertEqual(self.risk_class(endpoint), "READ")
        self.assertEqual(self.risk_class(operation("/payments/{id}/charge", "searchPayment", method="POST")), "WRITE")


class ActionSwitchTests(unittest.TestCase):
    """The query and body action switches (_action_names_write) read action homographs with their object."""

    ACTIONS = ("openTicket", "closeTicket", "open_account", "close-account", "openaccount", "OpenDispute",
               "OPEN_TICKET", "tickets.openTicket", "v1.openTicket", "tickets.openticket", "TICKETS.OPENTICKET",
               "chat.postmessage", "resolveIncident", "endSession", "\u043epenTicket")
    NOT_ACTIONS = ("open", "closed", "close", "OPEN", "openOrders", "v1.openOrders", "open_trades", "openInterest",
                   "resolveHostname", "listOpenTickets", "getTicketOpen")

    def test_homograph_actions_in_switches_are_refused(self) -> None:
        for key in ("action", "op", "command", "mode"):
            for value in self.ACTIONS:
                with self.subTest(key=key, value=value):
                    url = f"{BASE}/tickets/1001?{key}={value}"
                    self.assertIsNotNone(ss.query_write_risk(url))
                    self.assertIsNotNone(ss.concrete_request_risk("GET", url, BASE))
                    self.assertIsNotNone(ss.read_only_body_risk({key: value}))
                    self.assertIsNotNone(ss.read_only_body_risk({"filter": {"status": "open"}, key: value}))

    def test_state_filters_and_read_objects_are_sent(self) -> None:
        for key in ("action", "op", "mode", "status", "state", "filter"):
            for value in self.NOT_ACTIONS:
                with self.subTest(key=key, value=value):
                    url = f"{BASE}/tickets?{key}={value}"
                    self.assertIsNone(ss.query_write_risk(url))
                    self.assertIsNone(ss.concrete_request_risk("GET", url, BASE))
                    self.assertIsNone(ss.read_only_body_risk({key: value}))
        # Data fields are not switches: a ticket's own text may name the action.
        self.assertIsNone(ss.read_only_body_risk({"query": "openTicket", "title": "closeTicket"}))

    def test_vocabulary_actions_are_still_refused(self) -> None:
        for value in ("charge", "payout", "chargeCustomer", "delete"):
            with self.subTest(value=value):
                self.assertIsNotNone(ss.query_write_risk(f"{BASE}/orders/1?action={value}"))
                self.assertIsNotNone(ss.read_only_body_risk({"action": value}))


if __name__ == "__main__":
    unittest.main()
