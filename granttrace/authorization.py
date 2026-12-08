"""Read-only authorization decisions backed by explicitly configured evidence.

``private_data_paths`` is an operator assertion about the selected Owner data:
values at these paths are private to this Owner and must not be disclosed to
Anonymous. Visitor access is denied by default; an explicit sharing policy or
the explicitly required role may authorize this configured Visitor. A field name, a role keyword,
an HTTP status, and matching public response bodies do not establish that
assertion. These decisions make no claim about authoritative persisted state.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

from granttrace.diff import ResponseDiffEngine
from granttrace.models import HTTPResult, Verdict, json_values_equal
from granttrace.transactions import get_path, path_parts

# Why a clean Anonymous denial cannot conclude SECURE when Anonymous lacks the shared gateway header.
GATEWAY_ANONYMOUS_DENIAL_REASON = (
    "Anonymous was denied, but it does not send the shared gateway header the Owner sends "
    "(identity_isolation.shared_gateway_headers): the gateway can reject it for the missing header, "
    "so the denial does not show that the operation requires a per-identity credential"
)
# Why a denial of the Visitor's or a role's request is no authorization decision without proof that the
# server accepted its credential (no own-resource baseline in the same batch).
CREDENTIAL_NOT_ACCEPTED_REASON = (
    "The tested identity's request was answered with 401 Unauthorized: the server did not accept its credential "
    "(expired, revoked or malformed), so the denial is not an authorization decision"
)
CREDENTIAL_REJECTED_REASON = (
    "The tested identity's request received a credential-rejection response (an application 401 code or "
    "authentication-failure message): the server did not accept its credential (expired, revoked or malformed), "
    "so the denial is not an authorization decision"
)
CREDENTIAL_NOT_SHOWN_REASON = (
    "The tested identity received the denial Anonymous received (the same status and body, apart from per-request "
    "tracing members): the denial does not show that its credential was accepted, so it is not an authorization decision"
)


class AuthorizationEvidence:
    """Evaluate responses without making requests or changing resource state."""

    @staticmethod
    def assess(result: HTTPResult) -> Dict[str, Any]:
        assessment = ResponseDiffEngine.assess_response(result.status, result.body)
        assessment["complete"] = not result.error and not result.truncated
        return assessment

    @staticmethod
    def valid(assessment: Mapping[str, Any]) -> bool:
        return bool(assessment["complete"] and assessment["status_code"] == 200
                    and assessment["kind"] == ResponseDiffEngine.RESPONSE_VALID)

    @staticmethod
    def clean_denial(assessment: Dict[str, Any], result: HTTPResult) -> bool:
        return bool(assessment["complete"]
                    and assessment["kind"] == ResponseDiffEngine.RESPONSE_AUTH_DENIED
                    and ResponseDiffEngine.denial_body_is_clean(assessment, result.body))

    @classmethod
    def same_denial(cls, subject: HTTPResult, anonymous: HTTPResult) -> bool:
        """Whether ``subject`` received the denial ``anonymous`` received.

        Identical responses did. So did two clean JSON denials (a plain envelope or an RFC 9457
        problem body) with the same status that differ only in per-request tracing members
        (ResponseDiffEngine.without_tracing): frameworks and gateways add a fresh request_id,
        trace_id or timestamp to every response, so two answers from the same unauthenticated
        branch never match byte for byte. Any other difference makes them different denials.
        """
        if subject.error or subject.truncated or anonymous.error or anonymous.truncated:
            return False
        if subject.status != anonymous.status:
            return False
        if subject.body == anonymous.body:
            return True
        stripped = []
        for result in (subject, anonymous):
            assessment = cls.assess(result)
            status = assessment["status_code"]
            is_denial = assessment["kind"] == ResponseDiffEngine.RESPONSE_AUTH_DENIED or status == 404
            if not assessment["complete"] or not is_denial or assessment["data"] is None:
                return False
            # A 404 reaches a denial decision only as a not_found_is_denial denial; read it as one.
            if not ResponseDiffEngine.denial_body_is_clean(dict(assessment, not_found_denial=status == 404),
                                                           result.body):
                return False
            stripped.append(ResponseDiffEngine.without_tracing(assessment["data"]))
        return json_values_equal(stripped[0], stripped[1])

    @classmethod
    def credential_rejected(cls, result: HTTPResult) -> bool:
        """Whether ``result`` explicitly signals that the server rejected the caller's credential.

        True for HTTP 401, a denial JSON envelope with business/status code 401, or a complete
        authentication-failure message (token missing/invalid/expired/revoked, invalid/expired
        credentials, authentication required/failed, unauthenticated/not authenticated).
        Authorization denials (403 Forbidden, 200 {code: 403}, insufficient permissions, access
        denied) return False.
        """
        if result.status == 401:
            return True
        if result.error or result.truncated:
            return False
        return ResponseDiffEngine.is_credential_rejection(result.status, result.body)

    @classmethod
    def unaccepted_credential(
        cls, subject: HTTPResult, anonymous: Optional[HTTPResult], *, credential_accepted: bool = False,
    ) -> Optional[Tuple[str, str]]:
        """Why a denial of an authenticated identity's request is no authorization evidence, or None.

        Returns the decision-evidence flag and the reason. 401 Unauthorized or any explicit
        non-401 credential rejection (an application 401 code or authentication-failure message)
        says the server did not accept the credential for this request, whatever else the batch
        shows. The denial Anonymous received (same_denial: the same status and body, apart from
        per-request tracing members) does not show that it was accepted either, unless
        ``credential_accepted``: a valid own-resource baseline of that identity in the same batch
        shows it was. That baseline excuses only such a non-credential-rejection denial: the
        auditor sends the cross-resource request before it, and an own-resource endpoint that
        checks no credential, or a token not yet valid for the earlier request, can serve the
        baseline although the server rejected the credential for the request under test.
        """
        if subject.status == 401:
            return "subject_denied_with_401", CREDENTIAL_NOT_ACCEPTED_REASON
        if not credential_accepted and anonymous is not None and cls.same_denial(subject, anonymous):
            return "subject_denial_same_as_anonymous", CREDENTIAL_NOT_SHOWN_REASON
        if cls.credential_rejected(subject):
            return "subject_denied_with_401", CREDENTIAL_REJECTED_REASON
        return None

    @classmethod
    def _unaccepted_result(
        cls, subject: HTTPResult, anonymous: Optional[HTTPResult], evidence: Dict[str, Any], *,
        credential_accepted: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """The INCONCLUSIVE result replacing a SECURE that rests on an unaccepted credential, or None."""
        unaccepted = cls.unaccepted_credential(subject, anonymous, credential_accepted=credential_accepted)
        if unaccepted is None:
            return None
        flag, reason = unaccepted
        evidence[flag] = True
        evidence["missing_evidence"].append("accepted_credential_baseline")
        return cls._result(Verdict.INCONCLUSIVE, reason, evidence)

    @staticmethod
    def private_values(data: Any, paths: Iterable[str]) -> Dict[str, Any]:
        """Use exact approved business paths; never infer ownership from text."""
        values: Dict[str, Any] = {}
        for path in paths:
            if not isinstance(path, str):
                continue
            try:
                parts = path_parts(path)
            except ValueError:
                continue
            if any(isinstance(part, str) and (
                ResponseDiffEngine.is_request_metadata_key(ResponseDiffEngine.normalise_key(part))
                or ResponseDiffEngine.normalise_key(part) in ResponseDiffEngine.NON_RESOURCE_VALUE_KEYS
            ) for part in parts):
                continue
            found, value = get_path(data, parts)
            # Empty values and common boolean flags cannot identify Owner data.
            # An operator must select a concrete nonempty private scalar.
            if found and ((isinstance(value, str) and value.strip()) or type(value) in (int, float)):
                values[path] = value
        return values

    @classmethod
    def _evidence(
        cls, owner: HTTPResult, other: HTTPResult, anonymous: HTTPResult,
        private_data_paths: Iterable[str], other_name: str, not_found_is_denial: bool = False,
    ) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        owner_assessment = cls.assess(owner)
        other_assessment = cls.assess(other)
        anonymous_assessment = cls.assess(anonymous)
        if not_found_is_denial and cls.valid(owner_assessment):
            # The operation's opt-in: a 404 to the same request hides the object.
            other_assessment = ResponseDiffEngine.not_found_as_denial(other_assessment, other.body, owner_assessment)
            anonymous_assessment = ResponseDiffEngine.not_found_as_denial(
                anonymous_assessment, anonymous.body, owner_assessment)
        paths = () if isinstance(private_data_paths, (str, bytes)) else tuple(private_data_paths)
        owner_values = cls.private_values(owner_assessment["data"], paths)
        other_values = cls.private_values(other_assessment["data"], paths)
        matched = sorted(path for path, value in owner_values.items()
                         if path in other_values and json_values_equal(value, other_values[path]))
        evidence: Dict[str, Any] = {
            "policy_scope": "Configured Owner/Visitor/Anonymous identities and selected operation only",
            "private_data_paths": list(paths),
            "owner_private_data_paths": sorted(owner_values),
            "matched_private_data_paths": matched,
            "owner_baseline_valid": cls.valid(owner_assessment),
            "anonymous_denial_body_clean": cls.clean_denial(anonymous_assessment, anonymous),
            "responses": {
                "owner": ResponseDiffEngine.assessment_evidence(owner_assessment),
                other_name: ResponseDiffEngine.assessment_evidence(other_assessment),
                "anonymous": ResponseDiffEngine.assessment_evidence(anonymous_assessment),
            },
            "missing_evidence": [],
        }
        if not_found_is_denial:
            evidence["not_found_is_denial"] = True  # Recorded only when the operation opts in.
        if not cls.valid(owner_assessment):
            evidence["missing_evidence"].append("owner_baseline")
        if not owner_values:
            evidence["missing_evidence"].append("configured_owner_private_data")
        if not matched:
            evidence["missing_evidence"].append("owner_private_data_match")
        return owner_assessment, other_assessment, anonymous_assessment, evidence

    @staticmethod
    def _result(verdict: Verdict, reason: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
        return {"verdict": verdict, "reason": reason, "evidence": evidence}

    @classmethod
    def evaluate_auth(
        cls, owner: HTTPResult, anonymous: HTTPResult, *, requires_auth: bool,
        expected_public: bool = False, private_data_paths: Iterable[str] = (), not_found_is_denial: bool = False,
        anonymous_without_shared_gateway_header: bool = False,
    ) -> Dict[str, Any]:
        """Decide BROKEN_AUTH from the Owner baseline and the Anonymous response.

        ``anonymous_without_shared_gateway_header``: the Owner sends a shared gateway header
        (identity_isolation.shared_gateway_headers) that Anonymous does not send with the same
        value. A gateway can reject that request for the missing header before the application
        checks authentication, so its clean denial does not show that the operation requires a
        per-identity credential, and does not conclude SECURE.
        """
        own, anon, _, evidence = cls._evidence(
            owner, anonymous, anonymous, private_data_paths, "anonymous", not_found_is_denial)
        evidence.update({"requires_auth": requires_auth, "expected_public": expected_public})
        if anonymous_without_shared_gateway_header:
            evidence["anonymous_without_shared_gateway_header"] = True
        if not own["complete"] or not anon["complete"]:
            return cls._result(Verdict.INCONCLUSIVE, "An authentication response is incomplete or failed transport", evidence)
        if expected_public:
            if evidence["private_data_paths"]:
                return cls._result(Verdict.INCONCLUSIVE, "Public policy conflicts with configured Owner-private data paths", evidence)
            if (not requires_auth and cls.valid(own) and cls.valid(anon)
                    and json_values_equal(own["data"], anon["data"])):
                return cls._result(Verdict.PUBLIC, "Explicit public policy matches complete Owner and Anonymous baselines", evidence)
            return cls._result(Verdict.INCONCLUSIVE, "Public policy lacks equivalent baselines or conflicts with required authentication", evidence)
        if not requires_auth:
            return cls._result(Verdict.INCONCLUSIVE, "No authenticated access requirement establishes an anonymous authorization boundary", evidence)
        if not cls.valid(own):
            return cls._result(Verdict.INCONCLUSIVE, "A valid Owner baseline is required for authentication conclusions", evidence)
        if evidence["anonymous_denial_body_clean"]:
            if anonymous_without_shared_gateway_header:
                evidence["missing_evidence"].append("application_anonymous_denial")
                return cls._result(Verdict.INCONCLUSIVE, GATEWAY_ANONYMOUS_DENIAL_REASON, evidence)
            return cls._result(Verdict.SECURE, "Anonymous access was denied with a clean response and a valid Owner baseline", evidence)
        if evidence["matched_private_data_paths"]:
            if cls.valid(anon):
                return cls._result(Verdict.CONFIRMED, "Anonymous response exposes configured Owner private data on an authenticated operation", evidence)
            return cls._result(Verdict.SUSPICIOUS, "An error or denial response contains matching Owner private values; confirmation requires a valid response", evidence)
        if cls.valid(anon) and not evidence["owner_private_data_paths"]:
            return cls._result(Verdict.SUSPICIOUS, "Anonymous received valid data, but no configured private-data evidence proves sensitive exposure", evidence)
        return cls._result(Verdict.INCONCLUSIVE, "Anonymous response does not establish either clean denial or Owner private-data exposure", evidence)

    @classmethod
    def evaluate_bfla(
        cls, owner: HTTPResult, visitor: HTTPResult, anonymous: HTTPResult, *,
        role_policy: Mapping[str, Any], private_data_paths: Iterable[str] = (), candidate: bool = False,
        credential_accepted: bool = False,
    ) -> Dict[str, Any]:
        """Decide BFLA (and an RBAC role probe, passed as ``visitor``) on one batch of observations.

        ``credential_accepted``: the same batch shows that the server accepted the tested identity's
        credential (a valid own-resource baseline). Without it, a denial with 401 or the denial Anonymous
        received is not an authorization decision and does not conclude SECURE; with it, a 401 still is not
        (unaccepted_credential).
        """
        own, vis, anon, evidence = cls._evidence(
            owner, visitor, anonymous, private_data_paths, "visitor", role_policy.get("not_found_is_denial") is True)
        roles = {key: role_policy.get(key) for key in ("required_role", "owner_role", "visitor_role")}
        evidence.update({"role_policy": roles, "privileged_candidate": candidate})
        if role_policy.get("expected_public") is True and (roles["required_role"] or evidence["private_data_paths"]):
            return cls._result(Verdict.INCONCLUSIVE, "Public policy conflicts with the configured privileged role or Owner-private data", evidence)
        if not all(isinstance(value, str) and value.strip() for value in roles.values()):
            evidence["missing_evidence"].append("explicit_privilege_boundary")
            return cls._result(Verdict.SUSPICIOUS if candidate or any(roles.values()) else Verdict.INCONCLUSIVE,
                               "Administrative naming is a candidate only; explicit identity roles and required role are missing", evidence)
        if roles["owner_role"] != roles["required_role"]:
            return cls._result(Verdict.INCONCLUSIVE, "Configured Owner role does not establish the required privileged baseline", evidence)
        if not all(item["complete"] for item in (own, vis, anon)) or not cls.valid(own):
            return cls._result(Verdict.INCONCLUSIVE, "Complete responses and a valid privileged Owner baseline are required", evidence)
        if not evidence["anonymous_denial_body_clean"]:
            evidence["missing_evidence"].append("clean_anonymous_denial_body")
            return cls._result(Verdict.INCONCLUSIVE, "Anonymous access is not cleanly denied; the function-level boundary cannot be isolated", evidence)
        if roles["visitor_role"] == roles["required_role"]:
            if cls.valid(vis) and evidence["matched_private_data_paths"]:
                return cls._result(Verdict.AUTHORIZED, "Configured Visitor has the required role and accesses matching protected baseline data", evidence)
            return cls._result(Verdict.INCONCLUSIVE, "Visitor is configured with the required role, but authorized access lacks positive data evidence", evidence)
        if cls.clean_denial(vis, visitor):
            unproven = cls._unaccepted_result(visitor, anonymous, evidence, credential_accepted=credential_accepted)
            if unproven is not None:
                return unproven
            return cls._result(Verdict.SECURE, "Visitor lacks the required role and received a clean denial with a valid privileged baseline", evidence)
        if evidence["matched_private_data_paths"]:
            if cls.valid(vis):
                return cls._result(Verdict.CONFIRMED, "Visitor lacks the explicitly required role but receives configured protected Owner data", evidence)
            return cls._result(Verdict.SUSPICIOUS, "Visitor error or denial response contains protected Owner values; valid access is unproven", evidence)
        return cls._result(Verdict.INCONCLUSIVE, "Visitor access lacks positive protected-data evidence or a clean denial", evidence)

    @classmethod
    def evaluate_collection(
        cls, owner: HTTPResult, visitor: HTTPResult, anonymous: HTTPResult, *,
        policy: Mapping[str, Any], requires_auth: bool = True, credential_accepted: bool = False,
    ) -> Dict[str, Any]:
        """Decide collection BOLA; ``credential_accepted`` as for evaluate_bfla."""
        own, vis, anon, evidence = cls._evidence(
            owner, visitor, anonymous, policy.get("private_data_paths", ()), "visitor",
            policy.get("not_found_is_denial") is True,
        )
        expected_access = policy.get("expected_visitor_access", "deny")
        expected_public = policy.get("expected_public") is True
        evidence.update({"expected_visitor_access": expected_access, "expected_public": expected_public,
                         "requires_auth": requires_auth})
        if expected_access not in ("allow", "deny"):
            return cls._result(Verdict.INCONCLUSIVE, "Collection access policy is invalid", evidence)
        if not all(item["complete"] for item in (own, vis, anon)) or not cls.valid(own):
            return cls._result(Verdict.INCONCLUSIVE, "Complete responses and a valid Owner collection baseline are required", evidence)
        if expected_public:
            if evidence["private_data_paths"]:
                return cls._result(Verdict.INCONCLUSIVE, "Public policy conflicts with configured Owner-private data paths", evidence)
            if (not requires_auth and cls.valid(vis) and cls.valid(anon)
                    and json_values_equal(own["data"], vis["data"])
                    and json_values_equal(own["data"], anon["data"])):
                return cls._result(Verdict.PUBLIC, "Explicit public policy matches complete Owner, Visitor and Anonymous baselines", evidence)
            return cls._result(Verdict.INCONCLUSIVE, "Public collection policy lacks equivalent baselines or conflicts with required authentication", evidence)
        if not evidence["anonymous_denial_body_clean"]:
            evidence["missing_evidence"].append("clean_anonymous_denial_body")
            return cls._result(Verdict.INCONCLUSIVE, "Anonymous access is not cleanly denied; private collection isolation is unproven", evidence)
        if cls.clean_denial(vis, visitor):
            if expected_access == "allow":
                return cls._result(Verdict.INCONCLUSIVE, "Visitor was denied although the configured pair should have access", evidence)
            unproven = cls._unaccepted_result(visitor, anonymous, evidence, credential_accepted=credential_accepted)
            if unproven is not None:
                return unproven
            return cls._result(Verdict.SECURE, "Visitor collection access was cleanly denied with a valid Owner baseline", evidence)
        if evidence["matched_private_data_paths"]:
            if cls.valid(vis):
                if expected_access == "allow":
                    return cls._result(Verdict.AUTHORIZED, "Positive Owner private-data access matches the configured sharing policy for this pair", evidence)
                return cls._result(Verdict.CONFIRMED, "Visitor collection response exposes configured Owner private data", evidence)
            return cls._result(Verdict.SUSPICIOUS, "Visitor error or denial response contains Owner private values; valid collection access is unproven", evidence)
        return cls._result(Verdict.INCONCLUSIVE, "Absence of an Owner identifier or private-value match does not prove collection isolation", evidence)
