# Business authorization scenarios

[中文](business-scenarios.zh-CN.md) · [Back to the README](../README.md)

`python scripts/verify_business_scenarios.py` runs each scenario against a
temporary HTTP server on the local machine and writes
`dist/business-scenarios.json`. The truth of every scenario is defined before
the scan. False positives and false negatives are counted only on whether a
vulnerability is confirmed; uncertain results are listed separately, so that
"nothing found" is never counted as secure.

| Scenario | Relationship between Visitor and Owner | Read should be allowed | Should be confirmed |
|---|---|---|---|
| Explicit team sharing | The resource is explicitly shared with team members | Yes | No, `AUTHORIZED` |
| Administrator read | The Visitor is an administrator of the tenant | Yes | No, `AUTHORIZED` |
| Ordinary unshared resource | An unauthorized user in the same tenant | No | No, a trusted denial is `SECURE` |
| Cross-tenant isolation | A user without rights in the other tenant | No | No, a trusted denial is `SECURE` |
| Deliberate cross-tenant leak | Receives another tenant's data without rights | No | Yes, `CONFIRMED` |
| Deliberate same-tenant leak | Receives the Owner's data without rights | No | Yes, `CONFIRMED` |

Every account has its own valid own-resource baseline, and anonymous requests
are explicitly denied. The sharing and administrator scenarios set
`expected_visitor_access: "allow"`; the others set `deny`. Further tests cover
misconfiguration, an authorization expectation that conflicts with the
response, anonymous leaks and an invalid Visitor baseline: `allow` cannot hide
any of these evidence problems.

These are local models with a known business-authorization truth; no
production API is involved. For a real system, the business owner has to
confirm identities, team membership, tenant ownership, sharing scope and field
permissions, and then provide dedicated test resources. The local
false-positive and false-negative counts do not predict the detection rate on
a production API.
