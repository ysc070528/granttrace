"""RC-4: the documented read-only contract matches what the policy does.

The policy page no longer promises that no state-changing request is ever sent, and it, the
configuration guide and SECURITY.md name the classification, every authorization source, the
options that authorize reads or an action target path, and the residual limits the review listed.
The values are taken from the code, so a renamed source or signal fails here.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from pathlib import Path

from granttrace import cli as api_sentinel
from granttrace.scan_safety import AUTHORIZATION_SOURCES

ROOT = Path(__file__).resolve().parents[1]


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


class ReadOnlyContractDocumentationTests(unittest.TestCase):
    def test_the_policy_page_makes_no_absolute_promise(self) -> None:
        policy = read("docs/read-only-request-policy.md")
        self.assertNotIn("must never send a request that changes state", policy)
        self.assertIn("cannot prove that an operation has no side effects", policy)

    def test_the_policy_page_documents_classification_authorization_and_limits(self) -> None:
        policy = read("docs/read-only-request-policy.md")
        for text in ("WRITE", "READ", "UNKNOWN", "unverified_read", "undocumented_read", "read_authorizations",
                     "--authorize-unverified-reads", "read_authorization", "unverified_authorized",
                     "read_authorization_review", "target_path_authorization", "--allow-action-target-path <target path>",
                     "Every segment", "untrusted", "M5", "HttpTransport` directly"):
            with self.subTest(text=text):
                self.assertIn(text, policy)
        for source in AUTHORIZATION_SOURCES:
            with self.subTest(source=source):
                self.assertIn(f"`{source}`", policy)
        # Round three's earlier-segment warning is gone from the current contract.
        self.assertNotIn("target_path_prefix", policy)
        # The H7b wording (IR3-12): a concrete path is decided as the path it is.
        normalized = " ".join(policy.split())
        self.assertIn("A concrete path is decided as the path it is", normalized)
        # D-R4-01: Known limitations no longer claims a summary alone clears a homograph in a scan.
        self.assertNotIn("without an operationId or summary", normalized)
        self.assertNotIn("add an operationId or summary", normalized)
        # D-R4-02: Cross-method GET/HEAD fail-closed refusal on the same path is stated explicitly.
        self.assertIn("either refusal blocks both methods", normalized)

    def test_the_configuration_guide_and_security_policy_name_the_authorizations(self) -> None:
        configuration = read("docs/configuration.md")
        configuration_zh = read("docs/configuration.zh-CN.md")
        security = read("SECURITY.md")
        for source in AUTHORIZATION_SOURCES:
            for document in (configuration, configuration_zh):
                with self.subTest(source=source):
                    self.assertIn(source, document)
        for document in (configuration, configuration_zh, security, read("README.md"), read("README.zh-CN.md")):
            self.assertIn("read_authorizations", document)
            self.assertIn("--allow-action-target-path", document)
        self.assertIn("authorization_source", security)

    def test_the_cli_help_lists_both_authorization_options(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            api_sentinel.main(["--help"])
        self.assertIn("--authorize-unverified-reads", out.getvalue())
        self.assertIn("--allow-action-target-path [TARGET_PATH]", out.getvalue())


if __name__ == "__main__":
    unittest.main()
