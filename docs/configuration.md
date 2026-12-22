# Configuration guide

[中文](configuration.zh-CN.md) · [Back to the README](../README.md)

> **Safety boundary since 2.6.0.** GrantTrace cannot independently observe the
> authoritative persisted state of an external target named on the command
> line, so active PATCH / PUT checks stop before any write request and are
> recorded as `INCONCLUSIVE` (`unverified_state_authority`). Existing
> `--allow-write-tests`, `write_allowlist`, `field_map` and
> `consistency: strong` settings are still parsed, but they do not lift this
> block. The built-in `granttrace demo` checks its own database directly and
> shows the full PATCH write, independent readback and rollback. The design
> and review records are archived in the
> [state-authority review](audits/pr42-state-authority-review.md) and the
> [integration review](audits/pr43-integration-review.md).

## First-time setup

`OpenAPI → granttrace init → fill in and review → granttrace validate → granttrace plan → review → read-only scan`

For an external target the flow ends with the read-only scan; the active
PATCH of step 6 currently runs only in the built-in demo, which can check its
own data directly.

1. **Draft offline:**

   ```bash
   granttrace init --spec openapi.json config.local.json
   ```

   This writes `config.local.json` and `config.local.checklist.json`, listing
   the accounts, resource parameters, header and cookie values that GET
   operations require, and the independent readbacks PATCH / PUT would need.
   Business headers and cookies get one placeholder for each identity that
   sends the request (Owner, Visitor, Anonymous; merge them into `common` when
   they are the same). Required authentication headers are drafted in
   `identities.*.headers` and required authentication cookies in
   `identities.*.parameters`, for the Owner and Visitor only. A session cookie
   of an `apiKey` `in: cookie` scheme that a security requirement uses (such as
   `SESSIONID`) is drafted in `identities.owner.parameters` and
   `identities.visitor.parameters` even when the operation does not declare it,
   and is sent with every request of that identity; see
   [Session cookies](#session-cookies). Optional parameters, ignored
   declarations such as `Accept` and unsupported cookie forms are not drafted;
   the checklist says why for each. Existing files are never overwritten,
   example credentials and resource values from the specification are not
   copied, and nothing is sent. `write_allowlist` is empty: no active PATCH is
   authorized. The command also says how many read operations wait for your
   review (`read_authorization_review` in the checklist).

2. **Review the configuration and the checklist.** Fill in different, valid
   Owner and Visitor test credentials (or `${NAME}` references to environment
   variables, see [Credentials from environment variables](#credentials-from-environment-variables)),
   a disposable resource for each, and the expected business authorization.
   GrantTrace does not infer resource ownership, administrator or team sharing
   rights, `expected_visitor_access` or `expected_public`. Candidate write
   fields and GET paths are hints from the OpenAPI contract: confirm readback
   independence, `field_map`, consistency and the restore path yourself. A PUT
   readback must also return the complete root document, and `field_map` may
   only map a field to the same path. For a first read-only setup you can
   remove unfilled, unused `readbacks` and keep `write_allowlist: []`. Replace
   every `__GRANTTRACE_INPUT__:` placeholder, and remove `_granttrace_draft`
   only after the review; an unfinished draft still blocks validation, plans
   and scans.

3. **Validate the configuration against the selected specification offline**
   (no requests):

   ```bash
   granttrace validate --spec your-openapi.yaml --config config.local.json
   ```

   Check the counts, scope, mode and warnings in the output. Entries in the
   allowlist only mean that active PATCH configuration exists; this step does
   not enable write tests. A config-only check without a specification skips
   the operation and specification cross-checks; give `--spec` (see
   [the two validation scopes](advanced.md#two-validation-scopes)).

   With a specification, GrantTrace checks that configured operations are
   declared in it and that the explicit path and query parameter values that
   take effect satisfy the supported schema constraints. A missing allowlist,
   BOLA, operation-level parameter or readback-linked PATCH operation is an
   error. An independent GET readback that is not in the specification is
   still supported with a warning: confirm its path and parameters yourself;
   the warning does not show that the endpoint exists or can restore state.

4. **Generate and review the local plan:**

   ```bash
   granttrace plan --spec your-openapi.yaml --config config.local.json --export-json plan.local.json
   ```

   A plan sends **0 requests**: no login, no credential refresh, no DNS or
   connection probe, no GET and no PATCH. The stderr summary shows the number
   of checks and the write eligibility in the plan; `plan.local.json` holds
   only the plan JSON. `--target` is optional here; without it the plan uses a
   loopback placeholder.

5. **After review, keep the first real scan read-only.** Replace the example
   address with the authorized test target:

   ```bash
   granttrace scan --spec your-openapi.yaml --target https://authorized-test.example \
     --config config.local.json --export-json result.local.json
   ```

   A real scan sends read requests. There is no write option in the example,
   so it sends **0 PATCH** even when the configuration has an allowlist. The
   first real scan the console recommends is read-only as well.

6. **Enable active PATCH only later, when you need it.** Against an external
   target, PATCH / PUT still stop before the write and are recorded as
   `INCONCLUSIVE` even when every condition below is met (see the note at the
   top); the conditions describe a setup in which the authoritative state can
   be checked. They are: an explicit `write_allowlist`, a valid independent GET
   readback mapping, `--allow-write-tests` on a real scan, and the runtime
   snapshot, write and restore conditions. Confirm the dedicated disposable
   resource, field mapping, readback consistency and restore expectations
   first, then choose the write mode separately. Neither a configuration entry
   nor `writes_enabled` in a plan shows that the real target can be restored.

OpenAPI describes the interface contract; the validator checks the
configuration structure and the supported semantics. Neither shows resource
ownership, the intended authorization policy, legitimate test permission,
production readback consistency or a real PATCH restore. In particular,
`consistency: "strong"` is an agreement the operator has verified, not a
guarantee an offline tool can check.

## Legitimate team sharing and administrator access

```json
{"bola": {"GET /documents/{id}": {"expected_visitor_access": "allow", "resource_id_paths": ["id"]}}}
```

`expected_visitor_access` defaults to `deny`. Use `allow` only when the
business owner confirms that the current Visitor may read the selected Owner
resource. With a valid and different Visitor own resource, a trusted
anonymous denial and concrete cross-resource data evidence, the result is
`AUTHORIZED` and no finding is reported. A configured `allow` that is actually
denied is `INCONCLUSIVE`. `allow` never excuses an anonymous leak or an
invalid baseline.

The setting applies only to this identity and resource pair. To check the same
operation for an unauthorized user or another tenant, use another test
configuration with `deny`. GrantTrace never infers permissions from team or
role names. See [business scenarios](business-scenarios.md) for the truth
table and counts.

## APIs that hide other users' resources with 404

```json
{"bola": {"GET /books/{title}": {"resource_id_paths": ["book_title"], "not_found_is_denial": true}}}
```

Some APIs answer another user's resource with 404 instead of 403 (for example,
a lookup by "title + current user" treats another user's resource as
nonexistent). By default a 404 is not a denial: it can also mean a wrong
parameter value or a deleted resource, so the result is `INCONCLUSIVE`. Once
you have confirmed that the operation hides other users' resources with 404,
set `not_found_is_denial: true`. A 404 that the Visitor or Anonymous receives
then counts as a denial only when all of these hold:

- The Owner received a valid response to the same request (2xx, non-empty
  JSON).
- The 404 body is empty or only a "not found" denial: `{"detail": "Not found."}`,
  `{"status": "fail", "message": "Book not found!"}`,
  `{"code": 404, "message": "Resource not found"}`, Problem Details
  (`title: "Not Found"`, `status: 404`) and the like. The message must match
  a grammar such as "not found / does not exist / no such …" completely, with
  at most one word naming the resource type.
- The body contains no value from the Owner's response (`"alice not found"`
  does not count when the Owner is named alice).

Otherwise a 404 keeps its default meaning. When the conditions hold, BOLA can
conclude `SECURE` (confidence 0.95, below an explicit 403), and an anonymous
404 can serve as the clean denial baseline that BOLA confirmation and the
authentication check need. Broken Authentication, BFLA and collection checks
of the same operation use it as well; BOPLA field rules are not affected. The
evidence records `not_found_is_denial: true`, an accepted 404 is shown as
`AUTH_DENIED`, and the reason names the setting.

## Evidence policies for the additional read checks

The examples below are still per-operation `bola` settings.
`private_data_paths` states that the business owner has confirmed that **these
concrete values in the selected Owner baseline are the Owner's private data**.
Do not fill it in only because a field name looks sensitive or the response
contains the Owner's ID, and do not list public product names, generic states
or shared values.

```json
{
  "bola": {
    "GET /orders": {
      "private_data_paths": ["items[0].private_note"],
      "expected_visitor_access": "deny"
    },
    "GET /admin/settings": {
      "private_data_paths": ["deployment_secret"],
      "required_role": "administrator",
      "owner_role": "administrator",
      "visitor_role": "member"
    }
  }
}
```

Confirming an authentication exposure requires a valid Owner baseline, a
specification that really requires authentication, and a valid anonymous
response that exactly matches a confirmed private value. Public responses,
error wrappers, empty collections and HTTP 200 alone are never a high-severity
confirmation. A private match in an error or denial body stays a lead. An
operation-level `security` overrides the global one; `security: []` and
optional authentication containing `{}` allow anonymous access, so a missing
authentication cannot be confirmed for them. When the specification requires
no authentication but a field must still not be read anonymously or by other
users (for example a debug endpoint that lists every user's password), declare
that only the Owner may read it with a
[BOPLA field rule](#bopla-the-object-may-be-read-a-field-may-not); a field
`deny` is not affected by a public operation.

BFLA roles are compared exactly; role inheritance is not inferred. The Owner
must have the required role, the Visitor must not, and there must be evidence
of protected business data and a clean anonymous denial baseline. Admin paths,
tags, operationIds and summaries only select candidate checks; without a
permission policy a serious privilege escalation cannot be confirmed. A
public policy that conflicts with a required role or private-value policy
conservatively gives `INCONCLUSIVE`.

Authenticated collections without a selector are compared read-only. Without
a private-value policy, neither the Visitor's 200 nor "no Owner ID in the
response" shows isolation. A collection without a path placeholder whose
private paths are configured also supports query parameters such as
pagination. An exact array index does not follow reordering or other records
on other pages; a renamed value, a different index or an unconfigured field
can be missed, so no match never shows that the API is secure. Only a clean
Visitor denial with a valid Owner baseline can be `SECURE`, and only for the
scope of that denial. Explicitly allowed sharing still needs positive data
evidence and a clean anonymous denial, and its result is `AUTHORIZED` for the
selected identity pair only.

Existing object selectors keep the BOLA evidence model by default; adding an
explicit private-value or role policy adds separate checks. One set of GET
observations can support several checks, so requests are not repeated for
each. Endpoints are deduplicated by method and specification path. Without
BOPLA, the confirmed count keeps the meaning of the original checks; operations
with BOPLA are deduplicated by the related-leak groups described below. A
conclusive endpoint needs a conclusive, actually attempted result for every
selected check.

`resource_id_paths` only declares object identifier evidence, not ownership of
the whole collection. Without an object selector and with only that older
policy, the original BOLA check stays `SKIPPED`. Authentication and function
checks are recorded separately; adding reviewed `private_data_paths` selects
the newer collection evidence model.

A PUT configuration that parses is not necessarily executable. An ordinary
external PUT is always blocked by the authoritative-state gate. Only a
controlled integration that observes the real state internally supports
`application/json` whole-root replacement: envelopes, non-identity field
mappings, ignored fields and baseline overrides are refused, and the complete
original snapshot is used to restore. That fixture capability is no proof for
a general external API. PUT exports no cURL command that contains only the
probe field.

## BOPLA: the object may be read, a field may not

`bopla` is a separate, explicitly enabled section of field permissions. It
does not change `bola.expected_visitor_access`, anonymous authentication or
function role rules. A shared object can still be `AUTHORIZED` under BOLA
while a field that only the Owner may read is checked against the BOPLA deny
rule. OpenAPI `security: []` allows anonymous reads of the operation, but does
not override an explicit field restriction. Neither `readOnly` nor field names
create read authorization rules.

The minimal example below has to be merged into an existing test identity
configuration. Have the business owner confirm the identities, resource
ownership, field permissions and the complete representation of the private
value first, then run the usual offline validation and read-only scan:

```json
{
  "parameter_values": {
    "GET /documents/{id}": {"owner": {"id": "doc-a"}, "visitor": {"id": "doc-b"}}
  },
  "bola": {
    "GET /documents/{id}": {"expected_visitor_access": "allow", "resource_id_paths": ["id"]}
  },
  "bopla": {
    "GET /documents/{id}": {
      "policy_id": "document-fields-v1",
      "context_id": "selected-owner-document",
      "resource_binding": {"id": "doc-a"},
      "fields": [{
        "rule_id": "note-owner-only",
        "path": "private_note",
        "baseline_representation": "full_private_value",
        "value_is_resource_specific": true,
        "access": {"owner": "allow", "visitor": "deny", "anonymous": "deny"}
      }]
    }
  }
}
```

`resource_binding` maps exact response paths to the values of the resource
selected for this run, for example `{"tenant_id":"tenant-a","id":"doc-a"}`.
Successful Owner and lower-privileged responses must match every anchor, with
the same JSON types. The values are selected explicitly; resource ownership
is not derived from parameters. An array field such as
`items[0].private_note` also needs an anchor in the same item, such as
`{"items[0].id":"doc-a"}`. Only the fixed position is compared; other items
and pages are not searched. A field of the same name at another path, in
another resource or in another context cannot reuse this rule's result.

Every field rule must give the Owner `allow`. Visitor and Anonymous
permissions are configured separately; a missing entry is unknown, not deny.
Configure `allow` for public or legitimately shared fields; a valid positive
comparison is then `AUTHORIZED`. Confirming a deny also needs
`full_private_value` and `value_is_resource_specific: true`. Both are business
statements: do not set them for public constants, generic states, common
repeated values or masked values. A missing statement, an invalid Owner, a
different value or type, a missing field, null, a mask, an incomplete response
or a failed binding never confirms, and never shows that the whole object is
secure either. Conflicting rules, invalid paths and non-GET configurations are
validation errors offline, and nothing is sent at run time.

GET observations of the same operation, resource and identity are shared
between checks, so fields do not repeat requests; an operation with only BOPLA
selected still needs the identity baselines. The default GET safety gate and
the external PATCH/PUT block stay in place. Response bodies and hashes of BOPLA
operations are not persisted, known private field values are always redacted,
and `--include-sensitive-evidence` cannot lift that. Fields, identity checks
and related-leak groups are counted separately; several labels do not add
independent findings. See [BOPLA read-only field authorization](bopla-readonly.md)
for every verdict, the counters and the unsupported cases.

## Parameter values and encoding

Prefer the native JSON type the parameter declares; older scalar strings are
accepted only under the rules below. Arrays and booleans are serialized as the
specification says, and independent readback uses the same encoder. See
[parameter serialization](parameter-serialization.md) for the supported and
refused forms.

An `integer` parameter accepts `1001` and the older string `"1001"`; the
string must be a canonical ASCII decimal integer such as `"0"` or `"-1"`.
`"01"`, `"+1"`, `"-0"`, values with whitespace, `"1001x"` and `"1.5"` are
refused, and a boolean cannot pass as an integer. An older `number` string must
be a valid JSON number, finite once parsed, with `str(parsed) == input`, so
the numeric text of the request does not change; `"1e2"` is never rewritten to
`100.0`. Besides native booleans, `boolean` accepts only the exact strings
`"true"` and `"false"`; aliases such as `"True"` or `"1"` are refused.

Strings that look like arrays or objects are never parsed into containers.
Accepted scalars must still satisfy the supported enum, numeric range, string
and container constraints after normalization; complex or unsupported schemas
cannot establish that a parameter is valid. An identity's `id` identifies the
identity; it does not replace the type of a parameter in `parameters`.

## Configuration structure

`config.json` is a JSON file in UTF-8, with or without a byte order mark. An
object that repeats a member is an error that names the line and column:
only the last value would count, so the file would not mean what a reviewer
reads. It can hold:

- `identities`: the ID, token, request headers and identity parameters of the
  Owner, Visitor and Anonymous. Strings here can read environment variables,
  see [below](#credentials-from-environment-variables).
- `parameter_values`: valid resource values for non-identity parameters, by
  `METHOD /path`.
- `write_allowlist`: the scope of PATCH / PUT checks. It is still subject to
  the authoritative-state gate; an ordinary external API is not unlocked by it.
- `readbacks`: the independent GET path, field mapping and consistency
  agreement of each write operation.
- `read_authorizations` (optional): operations the operator confirmed to be
  read-only that lack consistent read evidence (UNKNOWN) or were refused only
  because of specification metadata, listed by `METHOD /path`; see
  [read authorizations](#read-authorizations-read_authorizations).
- `bola` (optional): per-operation public and sharing policy, resource
  identifiers, private-data evidence paths, explicit function permission
  boundaries, and whether a 404 that hides a resource is a denial
  (`not_found_is_denial`).
- `bopla` (optional): exact field permissions per operation and selected
  resource; GET only. Field rules do not inherit public or sharing permission
  of the whole object.
- `identity_isolation` (optional): application-level gateway request headers
  that identities may explicitly share (`shared_gateway_headers`); see
  [shared gateway headers](#shared-gateway-headers-identity_isolation).

A short example:

```json
{
  "$schema": "https://raw.githubusercontent.com/ysc070528/granttrace/main/config.schema.json",
  "identities": {
    "owner": {
      "id": "1001",
      "token": "Bearer ${OWNER_TOKEN}",
      "parameters": {"user_id": "1001"}
    },
    "visitor": {
      "id": "1002",
      "token": "Bearer ${VISITOR_TOKEN}",
      "parameters": {"user_id": "1002"}
    },
    "anonymous": {"id": null, "token": null, "parameters": {}}
  },
  "write_allowlist": [
    "PATCH /api/users/{user_id}/settings"
  ],
  "readbacks": {
    "PATCH /api/users/{user_id}/settings": {
      "method": "GET",
      "path": "/api/users/{user_id}/profile",
      "consistency": "strong",
      "field_map": {"role": "role"}
    }
  }
}
```

Credentials can also be API keys, cookies or custom authentication headers in
`headers`. An HTTP header carries only ISO-8859-1 characters, so a token or
header value with any other character, such as a full-width letter, a
typographic quote or a leftover placeholder, fails validation instead of
failing on every request. Keep real configuration files in a secret manager or
in `.gitignore`, and never commit real credentials.

### Credentials from environment variables

Since 3.0, any string under `identities` can contain `${NAME}` references,
which are replaced with the value of the environment variable `NAME` when the
configuration is loaded:

```json
"identities": {
  "owner":   {"id": "1001", "token": "Bearer ${OWNER_TOKEN}"},
  "visitor": {"id": "1002", "headers": {"X-Api-Key": "${VISITOR_API_KEY}"}},
  "anonymous": {}
}
```

- References are resolved by `validate`, `plan` and `scan` (and the 2.x flag
  forms), before validation and before any request. The configuration file
  can then be committed or shared, and CI supplies the values from its secret
  store (see [the GitHub Action example](../examples/github-actions/granttrace-scan.yml)).
- Only strings under `identities` are resolved, because credentials belong
  there; resource values, policies and paths stay reviewable in the file. A
  `${` anywhere else is kept as written.
- `NAME` is a letter or underscore followed by letters, digits and
  underscores. `$${` writes a literal `${`; any other `${` that does not start
  a reference is an error.
- An unset or empty variable stops the command with exit code 2 before
  anything is sent. Messages name the variable and the configuration path
  (`environment variable OWNER_TOKEN is not set (in identities.owner.token)`),
  never a value. The console lists the variables it read, by name.
- Resolved values are treated like any other credential: they are redacted in
  every report and log, also with `--include-sensitive-evidence` (see
  [report privacy](advanced.md#report-privacy-and---include-sensitive-evidence)),
  and the identity isolation rules below apply to them.

GrantTrace reads the values once, when the configuration is loaded. To use a
short-lived token, fetch it before the run (for example in an earlier CI step)
and export it.

### Read authorizations (`read_authorizations`)

Every documented GET and HEAD operation, and every POST declared
`read_only: true`, falls into one of three classes:

- **WRITE**: there is a write signal (an action word in the path, a write
  switch in the query or body, a method override, or write wording in the
  operationId, summary or description). The scan refuses it.
- **READ**: there is no write signal and the operationId provides read
  evidence: its method part (parsed by namespace, as in `repos/get`,
  `BillingService.getInvoice`, `Orders_GetById`) starts with a read verb, or
  pairs an action homograph with a read object (`openPrice`,
  `resolveHostname`). Since 3.0, a drf-spectacular style
  `<path words>_list` / `<path words>_retrieve` on a GET or HEAD whose words
  all come from the operation's own path is read evidence too
  (`operation_id_framework_read_action`). A summary never turns an UNKNOWN
  operation into a read: it vetoes when it matches a write or side-effect
  rule, and when the operationId already starts with a read verb it can clear
  a resolvable homograph in the path (recorded as
  `specification_metadata_clearance`). It does not have to start with a read
  verb: a noun phrase ("User details") reads as usual, and a write described
  in words outside the policy vocabulary or in the passive voice ("The job is
  permanently deleted") is not recognized either. The scan sends it.
- **UNKNOWN**: neither, for example no operationId, or an operationId that
  starts with another word (`completeCart`, `payrent`). The scan **refuses it
  by default** (`safety_signal: unverified_read`).

Once you have confirmed that an UNKNOWN operation, or one refused only because
of specification metadata, really only reads, authorize it explicitly:

```json
{
  "read_authorizations": ["GET /carts/{cartId}", "POST /orders/search"]
}
```

- Each entry authorizes that operation only. An entry that matches no
  documented operation is a validation error and authorizes nothing.
- `--authorize-unverified-reads` authorizes every UNKNOWN GET and HEAD at once.
  It does not authorize POST and never releases WRITE.
- An authorization **never** releases a hard signal: a vocabulary action in
  the path (`/payments/{id}/refund`), an action in a filled value, a write
  switch in the query or body, a method override, an ambiguous path or a write
  method. An action homograph in a GET path that read evidence could clear
  (such as `GET /gists/{id}/star`) is released for that template's literal
  once authorized; filled values are still checked one by one.
- A POST still needs `read_only: true` and a request body in `bola`.
- The plan's and the JSON report's `read_authorization` record lists the
  `risk_class` and `authorization_source` of every read operation
  (`policy:read_evidence`, `specification_metadata_clearance`,
  `operator_authorization`, `operator_blanket`), and `unverified_authorized`
  lists each operation released without the policy's own read evidence, with
  the number of requests actually attempted; the console and the HTML report
  list them too. `specification_metadata_clearance` means that specification
  metadata cleared an action homograph: metadata is not trusted, and this is
  no proof of being free of side effects.
- The checklist that `granttrace init` writes lists the operations waiting for
  review in `read_authorization_review` (`pending`, with a reason code) and
  the operations no authorization can release (`not_releasable`).
- Some generators build operationIds from the path and the HTTP method alone.
  3.0 accepts the drf-spectacular form above, and NetBox 4.7.6 now has 304 of
  its 307 GET operations READ by default; the other 3 stay UNKNOWN. A
  generator whose names carry no read verb at all still leaves every GET
  UNKNOWN.
  - When no documented GET or HEAD operation is released, the console says so
    and the checklist adds `read_authorization_review.no_read_evidence`.
  - Review the operations and list them in `read_authorizations`, or, in a
    test environment, use `--authorize-unverified-reads`, which still refuses
    every operation with a write signal.
  - See [the read-only request policy](read-only-request-policy.md#operationids-generated-from-the-http-method).

When any segment of the target URL's path (`--target`) names an action (such
as `https://host/x/delete-all/api/v1`), the scan refuses the target before
sending. Once you have confirmed that the path is safe, authorize that exact
path with `--allow-action-target-path <target path>`; a different path is
still refused. The authorization covers only the target base path; every
request below it is still checked, and the plan and report record it in
`target_path_authorization`.

### Session cookies

A session cookie that the specification declares with `apiKey`, `in: cookie`
is an authentication credential of the identity. Write it, under the name the
scheme declares, in `identities.<identity>.parameters` (where
`granttrace init` drafts it) or in that identity's `headers.Cookie`, not both.
It is sent with every request of that identity (GET, read-only POST and role
probes alike) and merged with the identity's `Cookie` header and declared
business cookies into one `Cookie` header. Anonymous never sends it.

```json
"identities": {
  "owner":   {"id": "1001", "parameters": {"SESSIONID": "${OWNER_SESSION}"}},
  "visitor": {"id": "1002", "parameters": {"SESSIONID": "${VISITOR_SESSION}"}},
  "anonymous": {},
  "roles": {
    "admin":  {"role": "administrator", "parameters": {"SESSIONID": "${ADMIN_SESSION}"}},
    "viewer": {"role": "viewer", "parameters": {"SESSIONID": "${VIEWER_SESSION}"}}
  }
}
```

Configuration validation, `APISentinelAuditor` construction and every request
use the same identity rules (`granttrace/identity_auth.py`):

- The Owner, the Visitor and every role need valid authentication material: a
  token, an authentication header or a session cookie. Ordinary cookies such
  as theme or language are not credentials: when the specification declares
  session cookies only those count, otherwise cookies are recognized by name
  (such as `session`, `sid`, `token`, `auth`). An identity with only ordinary
  cookies is refused, so that its requests are not sent unauthenticated and a
  401 is not misread as an authorization denial.
- Between the Owner and the Visitor, and between any two roles, the
  authentication material must differ, and **by default they cannot share the
  value of any request header or session cookie that may identify the
  caller**: `Authorization`, `apiKey` headers the specification declares,
  headers listed in `auth_header_names`, and headers whose names look like a
  key, token, secret, session, sid, user, credential or signature (such as
  `X-API-Key`, `X-Gateway-Token`, `Ocp-Apim-Subscription-Key`, `X-SessionKey`,
  `X-User-Id`), as well as cookies whose names look like a session
  (`JSESSIONID`, `PHPSESSID`, `connect.sid` and so on, even when the
  specification declares another cookie). Changing only a second cookie or the
  Bearer token does not hide a shared credential. Ordinary headers such as
  `Accept`, `X-Tenant-Id` and `X-Request-Id` may be the same. The only
  exception is an explicitly authorized and validated shared gateway header,
  described below.
- A specification's `security` lists alternatives (OR); the schemes in one
  alternative must all be provided (AND). A credential included in every
  alternative of every security requirement (including `Authorization`) is
  required: the Owner, the Visitor and every role either all send it or none
  does; so do authentication headers listed in `auth_header_names`. An identity
  missing a required credential would be refused as unauthenticated, and that
  refusal would be misread as an authorization denial. When the specification
  offers alternatives (such as `[{bearerAuth: []}, {sessionAuth: []}]`),
  identities may authenticate in different ways.
- Anonymous cannot carry a session cookie or a declared authentication value,
  including in `identities.anonymous.parameters` and
  `parameter_values.*.anonymous`, nor a `Cookie` header of its own. Session
  cookies cannot be written in `parameter_values` `common` or in
  operation-level shared values either.
- A session value must be a valid RFC 6265 cookie value, without semicolons,
  whitespace, quotes or commas.

When an identity is modified after construction, it is checked again, as it
is at that moment, before every request is built: an identity that breaks a
rule sends nothing, the affected checks are `INCONCLUSIVE` or `ERROR`, and the
reason says "no request was sent". Error messages list identity, header and
cookie names, never values.

A parameter that only looks like an authentication cookie by name, without a
security scheme (for example `session_token` declared on an operation), is
sent from `identities.*.parameters` only with the operations that declare it,
and does not count as the identity's authentication material.

### Shared gateway headers (`identity_isolation`)

Some APIs require every caller to send both an application-level gateway key
(such as an API gateway subscription key, the same for every test account) and
its own Bearer token. Such sharing is refused by default; it is allowed only
when the operator lists the header explicitly and the specification passes a
complete per-operation check:

```json
{
  "identity_isolation": {"shared_gateway_headers": ["X-API-Key"]},
  "identities": {
    "owner":   {"id": "1001", "token": "Bearer ${OWNER_TOKEN}",   "headers": {"X-API-Key": "${GATEWAY_KEY}"}},
    "visitor": {"id": "1002", "token": "Bearer ${VISITOR_TOKEN}", "headers": {"X-API-Key": "${GATEWAY_KEY}"}},
    "anonymous": {}
  }
}
```

See [`examples/shared-gateway-key/`](../examples/shared-gateway-key/) for a
complete example. A listed header is accepted only when all of the following
hold (configuration validation, the Python API
`APISentinelAuditor(..., identity_isolation=...)` and the check before every
request apply the same rules):

- It is not `Authorization`, `Proxy-Authorization` or `Cookie`, its name does
  not look like a session (`X-Session-Key`, `X-SessionKey`, `SessionId`,
  `X-Sid` and so on), and it is not in `auth_header_names`.
- Every operation of the specification resolves the way the scanner actually
  uses it: path item `$ref`s (OpenAPI 3.1 `components/pathItems`, 3.0 external
  files) are expanded too, and every `security` declaration is well formed. Any
  operation or declaration that does not resolve means refusal.
- No operation lets the shared credential authenticate on its own:
  `[{ApiKeyAuth: []}]`, `[{ApiKeyAuth: []}, {bearerAuth: []}]` and, with an
  anonymous alternative, `[{ApiKeyAuth: []}, {}]` all cause refusal (`{}` only
  allows anonymous access; it does not cancel the key-only alternative).
- An alternative containing the header cannot contain a scheme GrantTrace
  cannot send or check (an undefined scheme, a key in a query parameter,
  mutual TLS).
- On every operation the header applies to (those that declare it when the
  specification declares it, otherwise every protected operation), every
  identity satisfies an alternative that contains its own separate credential.
- The specification has at least one protected operation; a configuration
  without a specification cannot be checked and is refused.

Even when all of this holds, GrantTrace has only shown that the
**specification** requires a separate credential for each identity, not that
the backend identifies the caller by it. Therefore:

- The console prints `[WARN] identity_isolation.shared_gateway_headers authorizes ...`.
- The JSON report and the plan gain a top-level `identity_isolation`:
  `shared_gateway_headers` (the names the configuration authorizes),
  `shared_in_scan` (the names actually shared with the same value in this
  run), `"authorized_by": "configuration"`,
  `"backend_identity_binding": "unverified"` and an explanation.
- The HTML report shows an identity isolation notice before the scope notice:
  shared gateway headers are authorized by the configuration, but the backend
  identity binding is unverified.
- Reading the results: if the backend identifies callers only by the shared
  header, several identities look like one caller, which can produce
  `CONFIRMED` or `SUSPICIOUS` (to be checked by hand), or `INCONCLUSIVE` when a
  baseline fails.
- When Anonymous does not send the shared header (or sends another value), the
  gateway may refuse it for the missing header, and that refusal does not show
  that the operation requires a separate credential per identity. On
  operations where the Owner sends the header, `BROKEN_AUTH` and BOPLA field
  rules with Anonymous as the subject are therefore `INCONCLUSIVE`
  (`decision_evidence.anonymous_without_shared_gateway_header: true`), not
  `SECURE`; the authentication requirement of those operations was not tested
  in this run.
- Other `SECURE` results require that identities sending the same shared
  header received different authorization results, which a backend that
  identifies callers only by the shared header cannot produce. See below for
  expired credentials.

Upgrade note (2.8.0): a previously accepted configuration in which several
identities send the same value in a header that may identify the caller (such
as a shared `X-API-Key`, `X-Gateway-Token` or `Ocp-Apim-Subscription-Key`) is
now refused at validation and construction (exit code 2), and nothing is sent.
Give each identity its own value, or, after confirming that it is an
application-level gateway key, declare it in the specification with a
separate per-identity credential on every operation and list it in
`identity_isolation.shared_gateway_headers`. Do not work around it by leaving
the header out of the Visitor's requests: a request without the gateway key is
refused, and that refusal can be misread as an authorization denial.

A static check cannot decide the following; confirm them yourself:

- The required-credential rule is not checked per operation and does not
  expand path item `$ref`s: an identity can authenticate with a credential the
  specification does not describe (`auth_header_names`, per-operation
  authentication cookies in `parameter_values`), and only a credential
  included in every security requirement is checked as required. When the
  specification offers alternatives, an identity carrying only some other
  credential (satisfying neither alternative) is not refused. The shared
  gateway header authorization, by contrast, is checked on every resolved
  operation as described above.
- Undefined scheme names, API keys in query parameters and mutual TLS do not
  take part in the required-credential decision; in the same alternative as a
  shared gateway header, they cause the sharing authorization to be refused.
- A header whose name does not look like a credential but that the backend
  uses to identify the caller (such as a custom `X-Account`) is not refused by
  default; give each identity a different value for it, or list it in
  `auth_header_names`.
- Two different credentials can belong to the same account. For a correctly
  protected API, the Visitor's own-resource baseline then fails and BOLA is
  `INCONCLUSIVE`; role probes have no such baseline, so a lower-privileged role
  that is really a privileged account is confirmed as an RBAC violation.
- A denial is authorization evidence only when the server accepted that
  identity's credential. Collection BOLA, BFLA, the RBAC role probes and the
  Visitor's BOPLA field rules have no valid Visitor own-resource baseline in
  the same batch. When the Visitor's or the role's request is answered with an
  explicit credential rejection — HTTP `401`, a JSON denial envelope carrying
  business or status code `401` (such as `200 {"code": 401}` or
  `200 {"code": 401, "message": "token expired"}`), a recognized complete
  authentication-failure message (such as `"Token expired"`, `"invalid token"`,
  `"Unauthenticated"`, `"Authentication credentials were not provided."`,
  `"Token has been revoked"`, or `"令牌已过期"`), or an RFC 9457 problem detail
  whose `title` is a recognized authentication-failure message — or with the
  same denial Anonymous received (the same status, and the same body apart from
  per-request tracing members such as `request_id`, `trace_id` and `timestamp`,
  which are ignored only in a clean JSON denial body or an RFC 9457 problem
  detail), the result is `INCONCLUSIVE` (`reason_category: missing_baseline`,
  `decision_evidence.subject_denied_with_401` or
  `subject_denial_same_as_anonymous`), not `SECURE`. For backward compatibility
  (and to preserve the evidence-redaction allowlist), the legacy flag name
  `decision_evidence.subject_denied_with_401` is reused for all recognized
  credential rejections above and means "the credential was rejected", not
  exclusively HTTP `401`. Object BOLA, BFLA on an object operation and field
  rules with an own-resource baseline have a valid own-resource baseline that
  shows the credential was accepted, which excuses a non-credential-rejection
  denial equal to Anonymous's; but a cross-resource request answered with 401
  is `INCONCLUSIVE` (`subject_denied_with_401`) whatever its own-resource
  baseline shows, and the same applies to every other explicit
  credential-rejection signal listed above.
- The requests of a batch are sent in this order: Owner, the Visitor's
  cross-resource request, Anonymous, the Visitor's own-resource baseline. If
  the credential expires between the two Visitor requests, the own-resource
  baseline fails with it and the check is `INCONCLUSIVE`. A valid own-resource
  baseline only shows that the credential was accepted in that later request,
  not in the cross-resource request: for example, when the own-resource
  endpoint does not check credentials at all (readable without
  authentication), or the token was not yet valid when the cross-resource
  request was sent.
- Remaining limits:
  - Ambiguous or authorization-style credential rejections: if a server rejects
    an expired or invalid credential using a response treated as an
    authorization denial — such as an empty `403` body, `403 {}`, `Forbidden`,
    `Unauthorized`, `Access denied`, or `未授权` — and that denial differs from
    what Anonymous received (or occurs in a batch with a valid own-resource
    baseline), GrantTrace still treats it as an authorization denial and may
    conclude `SECURE`. Completely unrecognized `403` denial messages outside
    GrantTrace's denial vocabulary (such as `"Session expired"` or
    `"Login required"`) do not form a clean denial and instead yield
    `INCONCLUSIVE` (safe against false `SECURE`, though without
    `subject_denied_with_401`).
  - Identical denials for Anonymous and forbidden identities: if an API returns
    the same denial to Anonymous and to a valid identity without permission,
    the checks above without an own-resource baseline can only be
    `INCONCLUSIVE`.
  - Possible false negatives on `2xx` business records: if a `2xx` response
    carries an envelope-level field (`status`, `message`, `reason`, `detail`,
    `description`, `msg`, or `error` at top level or inside a wrapper such as
    `data`/`result`) whose complete value matches a recognized denial phrase
    (such as `"Unauthorized"`, `"invalid credentials"`, `"unauthenticated"`,
    `"expired credentials"`, or `"token revoked"`), GrantTrace classifies the
    response as a denial rather than valid business data. A real unauthorized
    read can therefore be downgraded from `CONFIRMED` to `INCONCLUSIVE` (a
    false negative, though never `SECURE`).

## Semantic validation and IDE schema support

GrantTrace has an offline semantic configuration validator
(`granttrace/config_validator.py`) and a JSON Schema
(`config.schema.json` at the root of the repository and the source
distribution):

1. **Schema and editor hints.** Put a `$schema` member at the top of the
   configuration:

   ```json
   {
     "$schema": "https://raw.githubusercontent.com/ysc070528/granttrace/main/config.schema.json",
     "identities": {}
   }
   ```

   A relative path such as `"./config.schema.json"` works too when the schema
   sits beside the file. Editors such as VS Code and PyCharm then complete
   members, check types and show descriptions on hover.

2. **Offline semantic validation (`granttrace validate`).** No target and no
   network connection are needed. It checks the configuration structure and the
   supported semantics:
   - the format of HTTP operation keys (exactly `<METHOD> /<path>` with one
     space, the method in upper case);
   - the complete mapping between `write_allowlist` and `readbacks` and the
     declared consistency (`consistency: "strong"`); it does not show that the
     real service meets that declaration;
   - symmetric collision checks between `ignore_readback_paths` and the write
     and readback paths;
   - identity credentials and the consistency of custom authentication header
     extraction, with the closest known name suggested for an unknown or
     misspelled member.

   ```bash
   # Check the configuration and the specification (exit code 0: the checks passed)
   granttrace validate --spec openapi.json --config config.json

   # Check the mock server's example configuration
   granttrace validate --spec examples/mock-server/openapi.json --config examples/mock-server/config.json
   ```

   - **Exit code 0:** the configuration passed the checks. Warnings keep this
     exit code; read them.
   - **Exit code 2:** the configuration has invalid members or semantic
     conflicts; every violation is listed with its path, the expected value and
     the actual value.

   > **Note:** a normal scan runs the same validation when it loads the
   > configuration, and refuses to start (exit code 2) when it fails. Passing
   > the offline check does not show that the business authorization policy is
   > right, and it does not authorize write tests.

## Additional read checks (since 2.7.0)

All three are enabled explicitly; without configuration they send no extra
requests.

### 1. BOLA for query-style POST

POST is not read-only in HTTP semantics. GrantTrace sends a POST only when all
of the following hold:

1. The POST operation in `bola` declares `"read_only": true` (the boolean
   `true`).
2. A request body is given: `body` (sent literally for every identity) or
   `identity_bodies` (see below).
3. Neither the path, the `operationId`, the `summary`, the `description` nor
   the concrete values filled into the path (such as the value of `{id}`)
   names a change (create, update, delete, add, register, login, send,
   approve and so on). In addition, the `operationId` must provide read
   evidence (its method part starts with a read verb such as search, query,
   lookup, find, get or list; a summary provides no read evidence and only
   vetoes when it matches a write or side-effect rule, and a write described
   outside the vocabulary or in the passive voice is not recognized).
   Otherwise the POST is UNKNOWN and is sent only when listed in
   `read_authorizations` (see [read authorizations](#read-authorizations-read_authorizations)).
4. A read action cannot "launder" a combined name: names that write when the
   resource does not exist, such as `getOrCreateCart`, `findOrCreateUser`,
   `fetchOrGenerateKey`, `getOrInitializeSession`, `findOrInsertRow`,
   `getAndSet`, `getOrPut`, `getOrRefreshToken`, `getOrRotateKey`,
   `searchAndArchive`, `computeIfAbsent` and `createTableIfNotExists`, are
   always refused, in camelCase, snake_case, kebab-case, dotted form and path
   segments (`/carts/get-or-create`) alike. They are also refused when a
   resource name or modifier sits between the read action and the write
   (`getNextAndDequeue`, `fetchMessagesAndAck`, `getOrAutoCreate`), and when
   the name contains zero-width characters or combining marks. A summary or
   description such as "Get or create a cart", "Returns the cart, or creates
   one if none exists" or "If the cart does not exist, a new one is created"
   is refused too. GET and HEAD follow the same combination rules. Names such
   as `getOrDefault`, `findOrFail`, `searchByNameOrEmail`, `searchOrders` and
   "View or export a report" are not affected.
5. The body itself must not ask for a write: a GraphQL `mutation` (including
   forms with commas, comments and other ignored tokens); `action`, `op`,
   `mode` or `operationName` naming a write (including JSON Patch's
   `op: replace`, `cart.create`, `users:delete`); `_method: DELETE` or
   `X-HTTP-Method-Override` overriding the HTTP method; `upsert`,
   `createIfMissing`, `auto_create`, `save_search` and similar flags set to
   `true`; and `dry_run` set to `false`. JSON embedded as a string is checked
   too. Data fields that start with a verb, such as `create_by`,
   `update_time` and `delete_flag`, are not write switches. Offline
   validation reports the reason (without echoing the body) and the run stops
   before scanning.
6. The query string must not contain the same write switches (`?upsert=true`,
   `?create=1`, `?_method=DELETE`, `?dry_run=false`). Specification defaults,
   generated values of required parameters and values from
   `parameter_values` are all checked before sending, for GET and read-only
   POST alike (result signal `query`); `?page=2`, `?include_deleted=true` and
   `?store=1` are not affected.

If any condition fails, the check is `SKIPPED` or `INCONCLUSIVE` with 0
requests. The reason names the rule that matched (for example "read action
combined with a conditional write") without echoing the specification or the
body. An operationId or path word that mixes ASCII and non-ASCII letters (such
as `getOrCreate` with a Cyrillic look-alike for "e") is refused as well,
because its action words cannot be checked. These rules only stop obvious
writes and **cannot show** that a POST has no side effects; declare
`read_only` only for operations confirmed to be free of side effects. POST is
never retried on 429/503.

```json
{
  "bola": {
    "POST /api/documents/search": {
      "read_only": true,
      "identity_bodies": {
        "owner": {"doc_id": "doc_owner_1001"},
        "visitor_self": {"doc_id": "doc_visitor_2002"}
      }
    }
  }
}
```

- `identity_bodies.owner` selects the Owner's object. The Visitor's
  cross-resource request and the Anonymous request **repeat the Owner's body
  unchanged** and change only the credential. `visitor_self` (optional) selects
  the Visitor's own object as its baseline.
- `body` is always sent literally and is never interpreted as an identity
  mapping: `{"owner": "alice"}` is the body the server receives.
- Use either `body` or `identity_bodies`, not both. The body must be finite
  JSON (no NaN or Infinity), at most 64 KiB and at most 32 levels deep. A GET
  operation configured with `read_only`, `body` or `identity_bodies` is
  refused; GET never carries a body.
- A non-empty object, array, string or number (including `0`) selects an
  object and is compared as object-level BOLA; `{}`, `[]`, `""` and `false` are
  compared as a collection and need `private_data_paths` to confirm.

`X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override` headers in an
identity's or role's `headers` that override the method to anything but
GET/HEAD are refused by offline validation: those headers are sent with every
request of the identity and would turn reads into writes.

The same rules do not depend on the CLI. When `APISentinelAuditor` is built
directly in Python, an identity with a method-override header or a role body
that asks for a write is refused with `ValueError` at construction. Identities
modified after construction, and requests passed in some other way, are
checked again by the transport before sending: a request with a method
override header, a GET / HEAD / POST whose query string asks for a write, or a
POST whose body asks for a write never opens a connection; the result is
`ERROR`, the reason says "no request was sent", and it is not counted as a
sent request.

The static vocabulary does **not** recognize the following as writes; confirm
them by hand before declaring `read_only` or adding them to
`read_authorizations`:

- Names that only mean pulling or receiving queue messages (consuming them),
  such as `pollMessages` and `receiveMessages`. They contain no read verb and
  are `UNKNOWN`, so they are refused by default, but they are sent if you list
  them in `read_authorizations` (`markAsRead`, `consumeEvents`,
  `getNextAndLock`, `findExpiredAndClaim`, `getorcreatecart` and
  `GETORCREATECART` are all recognized as `WRITE` and refused since 2.8.0).
- A prefix verb of fewer than five letters run together with an unknown noun
  (such as a custom short abbreviation), or domain jargon without a vocabulary
  action word.
- Side effects described in the passive voice or in words outside the
  vocabulary, such as `"The job is permanently deleted"` or
  `"Each search increments the quota"`.
- `"export"` counts as a read (a download): `queryAndExport` and
  `"Search or export reports"` are not refused.
- Action fields in filter conditions, such as
  `{"filter": {"action": "delete"}}` and `?action=delete`, are refused as
  writes (conservatively). Values of action switches (`action`, `op`,
  `command`, `mode` and so on) that pair a homograph action word such as open
  or close with its object (`?action=openTicket`, `{"op": "closeAccount"}`) are
  refused too; a plain state filter (`?mode=open`, `?status=closed`) or its
  read object (`?action=openOrders`) is sent as usual.
- Idempotency (`Idempotency-Key`, PUT semantics) does not mean read-only;
  GrantTrace never releases an operation because of it.

### 2. Sensitive field hints (BOPLA heuristic)

Add `"detect_sensitive_exposure": true` to an operation. GrantTrace compares
the Owner's and the Visitor's values at the same JSON path and finds fields
with sensitive names (such as `phone`, `salary`, `password`, `id_card`) that
are not masked and where the Visitor received the Owner's value:

- The result is `CONFIRMED` only when `expected_visitor_access` is explicitly
  `"deny"`, the object-level BOLA of the same observations is `CONFIRMED`, and
  the value differs from the Visitor's own baseline at the same path.
  Otherwise it is `SUSPICIOUS` (a lead), with the missing evidence listed in
  `missing_evidence`. A field name alone never confirms anything.
- A value equal to the Visitor's own record (such as a shared switchboard
  number) is not reported; `expected_visitor_access: "allow"` and public
  operations are not checked.
- Reports contain field paths, not values; the Owner's sensitive values are
  added to the redaction list. Keys that are not identifiers (such as email
  addresses used as keys) are shown as `*` in paths. A response that exceeds
  the depth or node limits is `INCONCLUSIVE`; it is never partly analyzed.

```json
{
  "bola": {
    "GET /api/users/{id}": {
      "expected_visitor_access": "deny",
      "detect_sensitive_exposure": true
    }
  }
}
```

For a definite result on a single field, use a per-field rule in `bopla`
(see [BOPLA read-only field authorization](bopla-readonly.md)).

### 3. Role matrix (RBAC)

Define named roles in `identities.roles` and set `required_role` on an
operation:

```json
{
  "identities": {
    "owner": {"id": "1001", "token": "Bearer ${OWNER_TOKEN}"},
    "visitor": {"id": "1002", "token": "Bearer ${VISITOR_TOKEN}"},
    "anonymous": {},
    "roles": {
      "admin": {"token": "Bearer ${ADMIN_TOKEN}", "role": "administrator"},
      "operator": {"token": "Bearer ${OPERATOR_TOKEN}", "role": "operator"},
      "viewer": {"token": "Bearer ${VIEWER_TOKEN}", "role": "viewer"}
    }
  },
  "bola": {
    "GET /api/admin/settings": {
      "required_role": "administrator",
      "private_data_paths": ["signing_key"]
    }
  }
}
```

- Operations without `required_role` are not probed with roles. The first role
  whose `role` equals `required_role` is the privileged baseline; when that
  baseline is invalid, no other role is probed and the result is
  `INCONCLUSIVE`. Every other role sends the same request once (the same URL;
  a POST uses the Owner's body, which a role can override with its own
  `body`).
- The decision follows BFLA's evidence standard: a valid privileged baseline,
  a clean anonymous denial, and a valid response of a lower-privileged role
  that contains values from the baseline's `private_data_paths` give
  `CONFIRMED` (shown as `VIOLATION` in the matrix). Data without that evidence
  is shown as `UNPROVEN` (result `INCONCLUSIVE`); an HTML login page as
  `UNREADABLE`; a denial such as 401/403 as `DENIED`; 204 as `EMPTY`; a 404
  counts as a denial only with `not_found_is_denial`.
- Every probed role has its own `RBAC` record in the results, and conclusive
  coverage needs a conclusive result for every role. The matrix appears in the
  HTML report and in the JSON `rbac_matrix`; confirmed violations are exported
  as SARIF rule `GT-BFLA-001`.
- Roles cannot be named `owner`, `visitor`, `anonymous` or `roles`; every role
  header value is redacted.
- Each role needs its own authentication material, different from every other
  role, and must send the credentials required by every security requirement
  of the specification (see [session cookies](#session-cookies) for the
  rules); a session cookie goes in the role's `parameters` or
  `headers.Cookie`. Otherwise configuration validation and construction fail;
  a problem that appears only after construction makes that role's probe
  `ERROR`, and no unauthenticated request is sent that could be misread as a
  denial. An expired credential, or one that belongs to another account,
  cannot be detected statically; see the limits in the same section.
