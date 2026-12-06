# BOPLA read-only field authorization

[中文](bopla-readonly.zh-CN.md) · [Back to the README](../README.md)

BOPLA checks answer "this user may read the object, but not this property of
it". They cover field exceptions in legitimately shared and public objects, and
do not change the existing BOLA, Broken Authentication or BFLA rules. Without
configuration nothing changes; GrantTrace never infers account roles, business
privacy or sharing relationships.

## Configuration and trusted premises

The entry point is `bopla["GET /case-sensitive-path"]`; see the
[configuration guide](configuration.md#bopla-the-object-may-be-read-a-field-may-not)
for a complete example. Each operation describes one set of the existing
Owner / Visitor / Anonymous identities and one preselected resource context:

| Setting | Meaning |
|---|---|
| `policy_id` / `context_id` | Identifiers of the business-approved policy and of this resource relationship; do not put credentials or private values in them |
| `resource_binding` | Maps exact response paths to preselected scalar values; successful Owner and lower-privileged responses must match every anchor |
| `fields[].rule_id` / `path` | A unique rule identifier and an exact dot/bracket path, such as `profile.note` or `items[0].note` |
| `fields[].access` | The Owner must be `allow`; Visitor and Anonymous are each explicitly `allow` or `deny`; a missing entry is unknown |
| `baseline_representation` | Confirming a deny needs the business-approved `full_private_value`; this is not an authenticity guarantee the tool decides |
| `value_is_resource_specific` | Confirming a deny needs `true`: the business owner confirms that the complete value identifies protected data of this resource |

An early audit draft referenced the resource through `owner_parameter`; the
minimal implementation uses explicitly selected values such as
`resource_binding: {"id":"doc-a"}` and adds no parameter inference, so the
declared and checked object is visible in the configuration. Values must have
the response's JSON type: the number `1001` is not the string `"1001"`. The
request target is still selected with the existing `parameter_values` /
identity `parameters`, and a person must confirm that both name the same
resource.

When tenants reuse IDs, declare a complete composite anchor, such as
`{"tenant_id":"tenant-a","id":"doc-a"}`. A root collection array can use
`{"[0].id":"doc-a"}` and a wrapped collection `{"items[0].id":"doc-a"}`; every
selected array level needs an anchor in the same item. Array uniqueness is
judged on the combination of all anchors in the same item: different objects
in the same tenant pass, and a duplicated complete combination does not
confirm. A matching ID or field name alone never replaces evidence of a
protected private value.

Fields accept only identifiable non-empty strings or finite numbers. Booleans,
null, empty values, containers, request metadata, error wrappers, public
constants, generic states and already masked Owner baselines do not identify
private data. Known masks such as `*`, `•`, `●`, `…` or redacted/masked text
cannot confirm a complete value; an unknown custom masking scheme cannot be
recognized automatically, so the business owner must still confirm the
complete-private-value statement. When the same value is observed in the
Visitor's own resource, it no longer counts as identifying the Owner's data on
its own. Do not fill in the resource-specific statement just to get a
confirmation.

A field `allow` is not derived from a whole-object deny, and a field `deny` is
not overridden by `bola.expected_visitor_access: allow` or by a public
OpenAPI operation. OpenAPI `readOnly` documents the read/write contract; it is
not evidence of access authorization. Names such as password, token or secret
never select or confirm a field automatically.

## Results

| Result | Required evidence and meaning |
|---|---|
| `CONFIRMED` | A valid field deny, a valid complete Owner value, an identifiable complete private value, the same resource / context binding, a complete valid business 200 for the lower-privileged identity, and the same path, type and value; no field permission for this identity |
| `AUTHORIZED` | An explicit field allow, valid Owner / lower-privileged responses, the same resource binding and positive exact-value evidence; no finding |
| `SECURE` | An explicit field deny, a valid private Owner baseline, and a clean denial of the lower-privileged identity without business data; it only says this rule, identity and resource were denied in this run |
| `SUSPICIOUS` | A valid private Owner value appears in an error, denial or business error body; valid field access cannot be shown, so it is not upgraded to a confirmation |
| `INCONCLUSIVE` | A missing policy, identity permission, baseline or resource binding, or a missing field, different value or type, transformed value, null, mask, truncation, transport error and the like; neither a confirmed leak nor a claim of security |
| `SKIPPED` | Blocked by the safe GET gate or outside the supported scope; the reason is kept, and it does not count as a valid comparison |

Invalid, duplicate or overlapping field rules are never resolved by silently
picking one: offline validation reports them, and at run time they block
before any request. Without field rules, no BOPLA security result comes from
an HTTP 200, a similar response or a clean anonymous denial. Not finding a
complete private value does not show that the API is secure either;
unconfigured fields and unobserved pages are always outside the result.

## Requests and reports

The feature takes GET responses only through the existing safe pipeline.
Static semantics, the built URL / query / identity parameters and the
transport safety gates are kept as they are; no POST, PUT, PATCH or DELETE is
sent, and unknown pagination links are not followed. The authoritative-state
block for ordinary external PATCH / PUT, restore verification and the global
write stop are not lifted by this configuration. GET filtering still cannot
find every business side effect, so review the plan and the target first.

Existing observations of the same operation, URL, identity and context are
reused; GETs are not repeated for each field or label. An operation that
selects only BOPLA still fetches the identity baselines it needs; "no requests
added to existing observations" cannot be generalized to every new
configuration sending zero requests.

Detection compares the raw in-memory responses. When any BOPLA policy is
enabled, no operation keeps response hashes from the start, and the public
HTML / JSON output leaves out response bodies, concrete URLs, free-form
response diagnostics and unclassified business extensions; the automatic cURL
template is left out too. This prevents cross-operation echoes from leaking
when an Owner baseline arrives late, fails or is never obtained. The price is
that older checks of the same scan also keep less public evidence; verdicts,
rules, field paths, match booleans, actual HTTP statuses and request counts
are kept. SARIF uses this processed evidence.

When a known private value is registered, earlier results and finding records
are cleaned in place under a lock, and reports take a consistent snapshot
under the same lock; `--include-sensitive-evidence` cannot lift this boundary.
The unfinished internal `auditor.results` may still contain business
observations awaiting classification and must not be exported as JSON
directly; use the CLI's public export or the report generator. Raw HTTP
responses are held in memory for the decision; this feature is not memory
wiping or crash dump protection. Scans without BOPLA keep their original
evidence and reproduction behavior.

Do not put real credentials, private values or secret field names in public
configuration labels such as policy identifiers or operation templates; the
configuration file is still sensitive data. When a private value happens to
equal a tool fact such as the `owner` label, the `CONFIRMED` state or HTTP
200, the tool label and the real number are kept rather than replaced with a
redaction placeholder; business content with the same value is still
protected.

## Counting and limits

One operation can produce several field × identity checks. Endpoints are
deduplicated by OpenAPI `(method, path)`; transport attempts, field counts and
confirmed leaked fields are recorded separately, and checks are not HTTP
requests. `http_requests_sent` counts sent requests that received response
headers; with failures without a response it is only a lower bound of what was
sent, and does not show that the server never received a failed request.
`transport_attempts` keeps every transport attempt, connection failures
included; fixture acceptance also checks the server log, and statistics are
never rewritten or invented.

`bopla_fields_checked` is the number of distinct fields with at least one
valid comparison; `bopla_field_checks` the number of field × identity results;
`bopla_fields_confirmed` the number of distinct fields with a confirmed leak.
An operation's field checks are complete and conclusive only when every
selected BOPLA rule of that operation has an actual, conclusive result; one
CONFIRMED or SECURE does not hide the INCONCLUSIVE of other fields.
Inconclusive, skipped and confirmed checks are counted separately as well.

Read leaks of the same operation, selected resource, context and
lower-privileged identity form one related-leak group: several fields, and
BOLA / BFLA / authentication / BOPLA labels sharing that group, do not add
independent confirmations, while the per-field results are kept. This is the
deduplication unit for related observations and **does not claim to have
identified an independent root cause in the code**; several groups of
different operations or identities may also come from one server defect.
SARIF leaves out related duplicates.

The first version does not support wildcard or recursive JSONPath, matching
reordered arrays, automatic object or page traversal, field aliases or
encoding / transformation inference, confirmation without keyed resources, role
inheritance or ABAC workflows. Strict binding can leave legitimate responses
without stable anchors, reordered or with duplicate IDs inconclusive. Without
production business policies and responses, no production coverage or
detection improvement percentage is claimed. Existing scenario truths and the
default read-only behavior are unchanged.
