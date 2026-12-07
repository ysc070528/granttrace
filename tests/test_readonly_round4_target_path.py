"""RC-2: the target base path is checked in every segment, refused by default, and authorized exactly.

Round three refused a target whose last path segment names an action and only warned about the
earlier segments (R-4 b): a scan of http://host/x4/delete-all/api/v1 sent every request below the
action. Every segment is now read with the same rule (target_path_risk), so such a target is
refused before any request. An operator may authorize the exact target path
(--allow-action-target-path <path>; allow_action_target_path='<path>'); the authorization covers
the base path only, never an operation path or any other request signal, and the plan and the
report record it. Every dynamic test counts the requests a 127.0.0.1 server really received.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import granttrace.scan_safety as scan_safety
from granttrace.auditor import APISentinelAuditor
from granttrace.transport import HttpTransport
from tests import readonly_round4_support as support

READ_OPS = [("GET", "/items/{itemId}", "getItem", "Get one item"),
            ("GET", "/items/{itemId}/delete", "getItemDeletion", "Get the item deletion")]


class TargetPathPolicyTests(unittest.TestCase):
    def test_every_segment_is_read_with_the_target_rule(self) -> None:
        for target in ("http://127.0.0.1:9/x4/delete-all/api/v1", "http://127.0.0.1:9/x5/admin/reset/v2",
                       "http://127.0.0.1:9/admin/impersonate/api", "http://127.0.0.1:9/x1/delete-all"):
            with self.subTest(target=target):
                self.assertEqual("target_path", (scan_safety.target_path_risk(target) or {}).get("safety_signal"))

    def test_prefixes_service_names_and_stages_are_not_refused(self) -> None:
        for target in ("http://127.0.0.1:9/x3/api/v1", "http://127.0.0.1:9/upload-gateway/api",
                       "http://127.0.0.1:9/", "http://127.0.0.1:9", "http://127.0.0.1:9/test/api"):
            with self.subTest(target=target):
                self.assertIsNone(scan_safety.target_path_risk(target))
        # A bare action homograph (an API Gateway stage named test) stays a warning.
        self.assertEqual([1], [w["segment"] for w in scan_safety.target_path_warnings("http://127.0.0.1:9/test/api")])

    def test_action_segments_are_reported_by_position_without_echo(self) -> None:
        self.assertEqual([2], scan_safety.target_path_action_segments("http://127.0.0.1:9/x4/delete-all/api/v1"))
        self.assertEqual([3], scan_safety.target_path_action_segments("http://127.0.0.1:9/x5/admin/reset/v2"))
        self.assertEqual([], scan_safety.target_path_action_segments("http://127.0.0.1:9/x3/api/v1"))
        # An earlier action segment is a refusal now, not a target_path_prefix warning.
        self.assertEqual([], scan_safety.target_path_warnings("http://127.0.0.1:9/x4/delete-all/api/v1"))

    def test_encoded_action_segment_is_read_once_decoded(self) -> None:
        self.assertIsNotNone(scan_safety.target_path_risk("http://127.0.0.1:9/x4/de%6Cete-all/api"))

    def test_exact_path_authorization(self) -> None:
        matches = scan_safety.target_path_authorization_matches
        target = "http://127.0.0.1:9/x7/delete-all"
        self.assertTrue(matches(target, "/x7/delete-all"))
        self.assertTrue(matches(target, "/x7/delete-all/"))
        self.assertTrue(matches(target, True))
        for wrong in ("/x7", "/x7/delete-all/api", "/other/delete-all", "", " ", False, None, "yes", 1):
            with self.subTest(wrong=wrong):
                self.assertFalse(matches(target, wrong))
        self.assertFalse(matches("http://127.0.0.1:9/", "/"))


class TargetPathAuditorAndTransportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="gt-r4-target-"))
        self.spec = support.write_spec(self.folder, READ_OPS)

    def auditor(self, target: str, **kwargs: object) -> APISentinelAuditor:
        return APISentinelAuditor(str(self.spec), target, request_delay=0.0, allow_http=True,
                                  identities_config=support.identities(["itemId"]), **kwargs)

    def test_auditor_refuses_an_earlier_action_segment(self) -> None:
        for target in ("http://127.0.0.1:9/x4/delete-all/api/v1", "http://127.0.0.1:9/x5/admin/reset/v2"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                self.auditor(target)

    def test_auditor_accepts_the_exact_authorized_path_and_records_it(self) -> None:
        auditor = self.auditor("http://127.0.0.1:9/x4/delete-all/api/v1",
                               allow_action_target_path="/x4/delete-all/api/v1")
        self.assertEqual({"authorization_source": "operator_authorization", "scope": "exact_path",
                          "action_segments": [2]},
                         {k: v for k, v in auditor.target_path_authorization.items() if k != "covers"})
        self.assertEqual("configured_target", self.auditor("http://127.0.0.1:9/x7/delete-all",
                                                           allow_action_target_path=True)
                         .target_path_authorization["scope"])
        self.assertIsNone(self.auditor("http://127.0.0.1:9/x3/api/v1").target_path_authorization)

    def test_auditor_refuses_a_mismatched_authorization(self) -> None:
        with self.assertRaises(ValueError):
            self.auditor("http://127.0.0.1:9/x4/delete-all/api/v1", allow_action_target_path="/x4/delete-all")

    def test_standalone_transport_refuses_every_request_below_an_earlier_action_segment(self) -> None:
        with support.LoopbackRecorder() as server:
            base = server.url + "/x4/delete-all/api/v1"
            for allow in (False, "/x4/delete-all", "/x4"):
                transport = HttpTransport(request_delay=0.0, request_timeout=5.0, max_response_bytes=65536,
                                          insecure_ssl=False, base_url=base, allow_action_base_path=allow)
                result = transport.send("GET", base + "/items/1", {})
                self.assertEqual(0, result.status)
                self.assertEqual("target_path", result.refusal["safety_signal"])
            self.assertEqual(0, server.hits("/x4/"))
            transport = HttpTransport(request_delay=0.0, request_timeout=5.0, max_response_bytes=65536,
                                      insecure_ssl=False, base_url=base, allow_action_base_path="/x4/delete-all/api/v1")
            self.assertEqual(200, transport.send("GET", base + "/items/1", {}).status)
            self.assertEqual(1, server.hits("/x4/delete-all/api/v1/items/1"))


class TargetPathCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(tempfile.mkdtemp(prefix="gt-r4-target-cli-"))
        self.spec = support.write_spec(self.folder, READ_OPS)
        self.config = support.write_config(self.folder, self.spec)

    def test_x4_x5_refused_x3_sent(self) -> None:
        with support.LoopbackRecorder() as server:
            for prefix in ("/x4/delete-all/api/v1", "/x5/admin/reset/v2"):
                code, _, err = support.scan(server, self.spec, self.config, target_suffix=prefix)
                self.assertEqual(2, code, err)
                self.assertEqual(0, server.hits(prefix.rsplit("/", 2)[0]), prefix)
            code, _, _ = support.scan(server, self.spec, self.config, target_suffix="/x3/api/v1")
            self.assertEqual(4, server.hits("/x3/api/v1/items/100"))

    def test_x7_sent_only_with_the_matching_exact_path(self) -> None:
        with support.LoopbackRecorder() as server:
            code, _, _ = support.scan(server, self.spec, self.config, "--allow-action-target-path", "/x7/wrong",
                                      target_suffix="/x7/delete-all")
            self.assertEqual(2, code)
            self.assertEqual(0, server.hits("/x7/"))
            code, report, err = support.scan(server, self.spec, self.config, "--allow-action-target-path",
                                             "/x7/delete-all", target_suffix="/x7/delete-all")
            self.assertEqual(4, server.hits("/x7/delete-all/items/100"), err)
            self.assertEqual("exact_path", report["target_path_authorization"]["scope"])
            self.assertEqual("operator_authorization", report["target_path_authorization"]["authorization_source"])

    def test_target_authorization_releases_no_operation_path_or_query_signal(self) -> None:
        with support.LoopbackRecorder() as server:
            support.scan(server, self.spec, self.config, "--allow-action-target-path", "/x7/delete-all",
                         target_suffix="/x7/delete-all")
            # GET /items/{itemId}/delete stays refused below an authorized target.
            self.assertEqual(0, sum(1 for _, path in server.requests if path.endswith("/delete")))
            auditor = APISentinelAuditor(str(self.spec), server.url + "/x7/delete-all", request_delay=0.0,
                                         identities_config=support.identities(["itemId"]),
                                         allow_action_target_path="/x7/delete-all")
            before = len(server.requests)
            result = auditor._http_request("GET", server.url + "/x7/delete-all/items/1?_method=DELETE")
            self.assertEqual(0, result.status)
            self.assertEqual(before, len(server.requests))

    def test_dry_run_records_the_authorization_and_sends_nothing(self) -> None:
        with support.LoopbackRecorder() as server:
            code, plan, _ = support.dry_run(self.spec, self.config, server.url + "/x7/delete-all",
                                            "--allow-action-target-path", "/x7/delete-all")
            self.assertEqual(0, code)
            self.assertEqual([2], plan["target_path_authorization"]["action_segments"])
            self.assertEqual([], server.requests)
            code, plan, err = support.dry_run(self.spec, self.config, server.url + "/x4/delete-all/api/v1")
            self.assertEqual(2, code)
            self.assertIn("names a state-changing action", err)
            self.assertEqual([], server.requests)


if __name__ == "__main__":
    unittest.main()
