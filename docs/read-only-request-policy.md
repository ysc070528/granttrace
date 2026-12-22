# Read-only request policy

[中文](read-only-request-policy.zh-CN.md) · [Back to the README](../README.md)

Unless the operator enabled the gated write checks, GrantTrace sends only the
requests its read-only request policy allows: a documented read operation with
consistent read evidence, or one the operator explicitly authorized, and only
when no request signal names a write. The policy lowers the risk of a
state-changing request; it cannot prove that an operation has no side effects.
Specification metadata is untrusted, a server can act on a read, and an
operator authorization moves the decision to the operator (see Read
classification and Known limits). This page describes how the policy is
layered, what each layer reads and how a refusal is reported. It is for
maintainers and for code that drives `HttpTransport` directly.

## Threat model

The specification, its examples, enums and defaults, remote `$ref`
documents and configured parameter values are **untrusted**: they may be
wrong, stale or hostile. The operator's own configuration (`--target`,
identities, `read_only` declarations, request bodies) is trusted to be what
the operator intended, but is still validated. The target server is assumed
to route the way common frameworks do, including permissive behaviour:
case-insensitive routing, method-override parameters and headers, matrix
parameters handed to handlers, and lenient request-line parsing.

The full specification-aware policy holds for the CLI, for `APISentinelAuditor`,
and for the supported auditor extension points (constructor arguments,
`request_guard`, and the documented auditor overrides `_http_request` and
`_authoritative_patch_state`). A program that drives `APISentinelAuditor`
(including its configured internal transport) gets the same target-scope,
route-ownership, `READ`/`UNKNOWN`/`WRITE` classification, POST declaration and
write refusals as a CLI scan (see Writes). A standalone `HttpTransport`
constructed directly without `APISentinelAuditor` enforces the transport base
and request layers only (method token, `WriteAuthorization` for non-read
methods, method-override headers/query/body, `GET`/`HEAD` body refusal, path
ambiguity, concrete path action rules below `base_url`, and action `base_url`
refusal); without an auditor or caller-supplied `read_guard`, `post_guard` and
`request_guard`, it has no OpenAPI specification, no target-scope route
ownership, no `READ`/`UNKNOWN` classification and no POST `read_only`
declaration check (see Known limits). Neither class is a sandbox against
arbitrary code running in the same Python process.

## Layers

Every request passes these decisions in order; any refusal wins and nothing is
sent.

| Layer (`policy_layer`) | Where | Decides on |
| --- | --- | --- |
| configuration validation | `granttrace.config_validator` | identities, method-override headers, read-only POST bodies, before any request |
| `auditor` | `APISentinelAuditor._http_request` → `_request_risk`, then the read policy gate | method token; GET/HEAD body; ambiguity; documented template metadata; concrete path; POST `read_only` declaration; write gates; for GET and HEAD, route ownership and the operation's read decision (a gate a subclass cannot override) |
| `transport_request` | `HttpTransport.request_decision` → `request_refusal_risk` | method-override headers, GET/HEAD bodies and body framing headers, write query strings, write POST bodies |
| `transport_base` | `HttpTransport.request_decision` → `write_authorization_risk`, then `read_policy_decision` → `concrete_request_risk` | method token; write authorization; ambiguity; concrete path below the fixed `base_url` |
| `transport_guard` | the optional `request_guard` (the auditor installs `_transport_request_risk`), the optional `post_guard` and `read_guard` (the auditor installs its POST declaration and read policy gates) | additional refusals only |

The transport layers read the `urllib.request.Request` that is about to be
sent: `get_method()`, `full_url` (after urllib unwrapped `<URL:...>` and
stripped spaces), the headers urllib keeps (one per case-insensitive name)
and the JSON body decoded from its bytes. The checked object is the sent
object.

## Read classification

Each documented GET and HEAD operation, and each POST declared
`read_only: true`, gets one of three classes when the auditor is built
(`granttrace.scan_safety.classify_read_operation`):

* **WRITE**: a write signal. The path rules and vocabulary below, a query or
  body write switch, a method override, or write wording in the operationId,
  summary or description (`read_only_risk`, the same rules as before).
* **READ**: no write signal, and positive read evidence in the operationId. The
  method part of the operationId — read after its namespace (`repos/get`,
  `BillingService.getInvoice`, `Orders_GetById`, `VirtualMachines_Get`,
  `UsersController_findOne`, a lowercase `__` namespace such as `users__get_user`,
  and the `{tag}-{route name}` operationIds FastAPI recommends for client
  generation such as `items-read_items`), keeping snake_case method names with uppercase
  suffixes intact (`get_order_byID`, `fetch_Order`), and stripping FastAPI-style
  lowercase HTTP method suffixes on all-lowercase snake_case identifiers
  (`read_item_items__item_id__get`) — leads with a read verb, or pairs an action
  homograph with an object it reads (`openPrice`, `resolveHostname`; see below).
  (The FastAPI `{tag}-{route name}` prefix is split off only before a snake_case
  function name, and only when the whole identifier does not already lead with a
  read verb; kebab-case names such as `get-user` and `list-for-org` are read
  whole.) For `read_evidence()`, a summary never supplies read evidence: it vetoes
  when it matches an existing write or side-effect rule, so noun
  phrases ("User details", "Health check") and summaries starting with `return`,
  `returns` or `download` ("Returns a user") remain READ, and when the operationId
  leads with a read verb on GET or HEAD, a non-write summary can disambiguate a
  clearable path homograph or singular resource noun
  (`specification_metadata_clearance`; see below). The read verbs are the
  words both existing read lists share (`get`, `list`, `read`, `fetch`, `find`,
  `search`, `query`, `show`, `view`, `describe`, `retrieve`, `lookup` and
  "look up", `browse`, `check`, `count`, `inspect`); no word was added for this
  rule. A summary alone is never read evidence, nor is a trailing HTTP method
  suffix (`nudge_user_users__user_id__get`) or a synthesized operationId
  (`get_/x`). The one exception for a trailing word is drf-spectacular's
  `<path words>_list` / `<path words>_retrieve` on a GET or HEAD (3.0, evidence
  `operation_id_framework_read_action`; see
  [below](#operationids-generated-from-the-http-method)).
* **UNKNOWN**: neither. No operationId, or an operationId whose method part does
  not lead with a read verb (`completeCart`, `payrent`, `cartHead`, `ping`,
  `me`, `healthCheck`, `nudge_user_users__user_id__get`).

A READ is sent, a WRITE is refused, and an **UNKNOWN operation is refused by
default** (`safety_signal: unverified_read`, `reason_category:
safety_policy`). A GET or HEAD request is sent only when it routes to a
documented operation that the policy allows: a GET to a documented GET, a HEAD
to a documented GET or HEAD (HTTP defines HEAD as GET without the body). A read
that routes to no documented operation is refused (`undocumented_read`), except
a readback the operator configured for a gated write (`readbacks.<op>.path`),
which still gets its own read decision: having no specification metadata, an
undocumented readback is UNKNOWN and needs an authorization. A refused
documented operation refuses every concrete request that may route to it: when
a specification documents both GET and HEAD on the same path with different
decisions, either refusal blocks both methods on that concrete path (even
though `read_authorization.operations` lists each documented operation's own
classification).

### Operator authorization

The operator can release an UNKNOWN operation, or one refused only because of
its specification metadata:

* `read_authorizations` in the configuration lists exact operation keys
  (`"GET /carts/{cartId}"`, `"POST /orders/search"`). Each entry releases that
  operation only; an entry that names no documented operation is a validation
  error and authorizes nothing.
* `--authorize-unverified-reads` (Python API: `authorize_unverified_reads=True`)
  releases every UNKNOWN **GET and HEAD** operation. It never releases a POST,
  and it never releases a WRITE.

An authorization releases an UNKNOWN operation, a WRITE whose only signals
come from the operationId, summary or description, and, for GET and HEAD, an
action homograph in the path that read evidence could have cleared
(`GET /gists/{id}/star`): the authorization stands in for the read evidence the
metadata lacks, for that template's literal only. It **never** releases a hard
signal: a vocabulary action in the path (`/payments/{id}/refund`,
`/items/{id}/delete`), a filled value that names an action, a query or body
write switch, a method override, an ambiguous path, or a write method. The
validation report warns about an authorization that cannot take effect, and a
POST is still sent only when `bola` declares it `read_only: true` with a body.

### OperationIds generated from the HTTP method

Some generators build every operationId from the path and the HTTP method
alone:

* drf-spectacular (Django REST framework) names a GET `<path tokens>_list` or
  `<path tokens>_retrieve` (`dcim_devices_list`, `dcim_devices_retrieve`).
  The suffix is the HTTP method: `retrieve` stands for every non-list GET,
  whatever the view does.
* Some projects also generate descriptions from the same template. NetBox,
  for example, describes its reads as "Get a list of … objects." and
  "Get a … object."

Since 3.0, such an operationId is read evidence
(`operation_id_framework_read_action`) when all of the following hold:

* the method is GET or HEAD;
* the operationId is lowercase snake_case and ends in exactly `_list` or
  `_retrieve`;
* every word before the suffix is a word of the operation's own path, taken
  from its literal segments (path parameters such as `{id}` do not count), so
  the name repeats the route and says nothing the route does not;
* and no write signal applies: the path, the summary, the description and every
  other rule keep their veto (`GET /api/orders/{id}/cancel/` named
  `orders_cancel_retrieve` is still WRITE).

The suffix only says that the generator saw a GET; the rule accepts it because
the words before it are the path's own and every write signal still vetoes.
Other suffixes (`_create`, `_update`, `_partial_update`, `_destroy`), mixed
case (`OrdersList`), extra words not in the path (`orders_items_list` on
`/api/orders/`) and POST are not affected. In NetBox 4.7.6, 304 of the 307 GET
operations are READ by default under this rule; the other 3 stay UNKNOWN
(`tests/data/real_specs/README.md` lists them). A generator whose names carry
no read verb at all still leaves its reads UNKNOWN. The console says so when no
documented GET or HEAD operation is allowed, and the checklist written by
`granttrace init` adds `read_authorization_review.no_read_evidence`.

To scan an API whose reads are UNKNOWN:

* Review the operations and list the ones that only read in
  `read_authorizations`.
* Or, against a test environment, pass `--authorize-unverified-reads`. It
  releases every UNKNOWN GET and HEAD at once, still refuses every operation
  with a write signal (a path such as `/payments/{id}/refund/` stays refused),
  and lists each released operation in the plan and the report.

Writing operationIds by hand (`@extend_schema(operation_id="getDevice")` in
drf-spectacular) gives the operations read evidence of their own.

### Authorization source

The plan (`granttrace plan`) gives every read operation its `risk_class` and, when the
policy allows it, its `authorization_source`:

| `authorization_source` | Meaning |
| --- | --- |
| `policy:read_evidence` | positive read evidence in the operationId (with no write veto in the summary), including `operation_id_framework_read_action` |
| `specification_metadata_clearance` | specification metadata cleared an action homograph; untrusted semantic evidence, not a verified proof that the operation has no side effects |
| `operator_authorization` | a `read_authorizations` entry |
| `operator_blanket` | `--authorize-unverified-reads` |

The plan and the JSON report carry a `read_authorization` record: the policy
text, the metadata trust statement, whether the blanket authorization was
given, the configured entries and those that matched nothing, every read
operation's decision, and `unverified_authorized`, which lists each operation
allowed without the policy's own read evidence (the last three sources) with
the number of requests the transport attempted for it (a HEAD request sent
through a GET-only route is counted against that GET operation). The console prints
one line per such operation (`Read authorized without read evidence: ...`)
and the HTML report lists them when there are any, so no unverified read is
sent silently. `granttrace init` lists the operations that need a decision in
the checklist's `read_authorization_review` (`pending`, with the reason code)
and those that no authorization releases (`not_releasable`).

## Path rules

A concrete path is what the server routes. Every segment and matrix piece is
checked, as sent and once decoded:

* a leading action word, read as words (`deleteReport`) and in the single case
  a case-insensitive router compares (`wItHdRaW`, `wıthdraw`, `WİTHDRAW`, full
  width);
* a compound write (`getOrCreate`, `findAndLock`, `createIfNotExists`);
* a `name=value` pair (matrix `;action=delete`, an exploded object) gets the
  query string's write-switch rules.

A path that NFKC normalization or a separator look-alike would route
differently is refused as ambiguous (`path_ambiguity`) before these rules: one
whose NFKC form changes the number of `/`, `\`, `?`, `#`, `;` or `%`
characters or adds a `.` or `..` segment (full-width dots and slashes, the
two-dot leader, the small full stop), and one that contains a division,
fraction or big solidus, a box-drawing diagonal or a set minus. A query string
is also checked in its NFKC form (`upsert＝true` is a write switch). Letters
that NFKC only reshapes (full width, accents, CJK text) are read as words.

### Routed positions and data positions

OpenAPI serialises a path parameter in `simple`, `label` or `matrix` style. A
value the router dispatches on is in a *routed position* and is checked as an
action word. A value the router does not dispatch on is in a *data position*
and is treated exactly like a query value: only explicit write switches are
refused.

| Serialisation | Example sent | Position of `withdraw` |
| --- | --- | --- |
| simple scalar | `/reports/withdraw` | routed: refused |
| label scalar | `/reports/.withdraw` | routed: refused |
| simple array, first element | `/reports/withdraw,a` | routed prefix: refused |
| matrix flag | `/reports;withdraw` | routed piece: refused |
| matrix value | `/reports;kind=withdraw` | data (like `?kind=withdraw`) |
| later array element | `/reports/a,withdraw` | data |
| behind a literal prefix | `/reports/report-withdraw` | data, same as the literal path |

A literal path and a template filled with the same value always get the same
decision.

### Action vocabulary

GET, HEAD and a declared read-only POST read action words with one vocabulary;
POST may only be stricter.

* The generic write verbs (`create`, `update`, `delete`, `transfer`, `upload`,
  ...) count in every form, plural and -ing included: `/transfers` and
  `/uploads` are refused, as they have been since v2.7.
* Every other word of the read-only POST vocabulary, the side-effect words and a
  few lifecycle verbs (`refund`, `charge`, `payout`, `redeem`, `renew`, `purge`,
  `clear`, `drop`, `destroy`, `truncate`, `flush`, `wipe`, `logout`/`log-out`,
  `log-in`, `sign-up`, `subscribe`, `unsubscribe`, `follow`, `confirm`,
  `verify`, `resend`, `retry`, `kill`, `ban`, `unlock`, `rotate`, `accept`,
  `decline`, `impersonate`, `run`, `reboot`, `restart`, `shutdown`, `abort`,
  `add`, `register`, `sync`, `refresh`, `toggle`, `increment`, `grant`,
  `invite`, `checkout`, `merge`, `move`, `upsert`, `archive`, `block`,
  `endsession`, `pause`, `suspend`, `deploy`, `rollback`/`roll-back`,
  `tear-down`, `opt-out`, `capture`, `void`, `dismiss`, `acknowledge`, `vote`,
  `join`, `release`, `lock`, `claim`, `settle`, `replay`, `reindex`,
  `regenerate`, `evict`, `erase`, `expire`, `freeze`, `migrate`, `escalate`,
  `drain`, `exec`, `broadcast`, `upvote`, `copy`, `fork`, `mark-as-read` and
  others; the full list is `granttrace.scan_safety._SIDE_EFFECT_ACTIONS` and
  `_SIDE_EFFECT_PHRASES`) counts in its base form in a path piece, a filled
  value or an operationId: `/payments/{id}/refund`, `/cache/purge`,
  `purgeCache`, `/docs/{id}/archive`. For GET and HEAD its plurals and -ing
  forms are collections and states (`/refunds`, `/runs`, `/jobs/running`,
  `/archives`); a declared read-only POST refuses every form, except a whole
  path piece that is one of the collection names `refunds`, `bans`, `unlocks`,
  `kills`, `declines`, `drops`, `retries` (`POST /refunds/search`).
* For GET and HEAD a following noun can make a noun compound, depending on the
  word. A metadata noun (`status`, `details`, `policy`, `url`, `requests`,
  `sessions`, `keys`, `metrics`...) does after any word except a clearing verb:
  `refund-status`, `sync-status`, `merge_requests`, `logout-url`. A record noun
  (`history`, `logs`, `list`, `records`, `results`) does only after a word that
  is also a common noun and does not take records as its object:
  `run-history`, `login-history`, `ban-list`, `change-log`, but not
  `archive-logs` or `merge-records`. After the clearing verbs `clear`, `purge`,
  `flush`, `wipe`, `truncate`, `destroy`, `drop`, `rotate`, `erase`, `nuke` and
  `obliterate` no noun makes a compound: "Clear state", "Clear history",
  `purge-logs` and `rotate-logs` are refused. After a verb that ends, pauses,
  extends or takes over a session (`logout`, `logoff`, `signout`, `signoff`,
  "log out", "log off", "sign out", "sign off", `kill`, `expire`, `kick`,
  "kick out", `evict`, `suspend`, `pause`, `lock`, `unlock`, `extend`, `renew`,
  `refresh`, `impersonate`), `session` and `sessions` are its object, not a
  compound: `logout-session`, `kill-sessions` and `refreshSession` are refused,
  while `checkout-sessions` and `login-sessions` are read. A path piece that is only such a noun-homograph word is named by the
  next piece: `/v1/checkout/sessions` is read, `/checkout` and
  `/checkout/{id}` are refused.
* An action after a noun at the end of a two- to four-word piece is refused
  (`session-logout`, `cache-purge`, `user_delete`, `jobs_run`), unless a read
  word or a noun-making modifier comes first (`get-logout-url`, `dry-run`,
  `test-run`, `last-update`, `auto-update`), or the last word is a noun
  homograph that heads the compound as an entity (`iOSRelease`,
  `price-change`, `security-patch`; the list is `_TRAILING_NOUNS`). The method part of a namespaced
  operationId is read on its own: `AuthController_logOut`, `Payments_Refund`,
  `BillingService.refundPayment`, `Orders#cancel`.
* A read action followed by a conjunction and any vocabulary word is a compound
  write: `getOrCreate`, `getOrRedeemVoucher`, `findAndArchive`, `getOrLogOut`.
* In a summary or description a side-effect word names the operation's action
  after a subject ("This endpoint refunds..."), as an imperative followed by a
  word that does not make a noun compound with it ("Refund a payment", not
  "Refund details" or the one-word title "Refund"), inflected with an object of
  its own ("Purges the cache", "Permanently purges all caches", "... and
  rotates its secret"), or as a phrasal verb around its object ("Logs the user
  out", "Ends the current session").
* A word written in one case (`deleteall`, `DELETEALL`, `createreport`,
  `getorcreate`, `?action=purgeall`) gets the decision of its camelCase
  spelling when it starts with an action verb of five or more letters and
  continues with something other than an inflection or derivation of that
  verb (`deleted`, `publishers`, `cancellations`, `enablement`, `refundable`).
  A continuation after an -ing, -ance, -ence, -ion, -ment, -ant or -ent form is
  read as a second word (`clearinghouse` as clearing house). Where the writer
  changed from lower to upper case (`ReSettlement`, `deletedItems`,
  `createdAt`), a verb is split out only if that change falls at the verb's end
  (`DeLeTeAlL`).
* A GET or HEAD identifier that mixes ASCII with look-alike letters of another
  script is read with the look-alikes folded (`r\u0435fund` with a Cyrillic e is
  `refund`); a declared read-only POST refuses any such identifier. Folding is
  applied after NFKC normalization, so full-width and mathematical letters
  read as the ASCII words they show.
* Action homographs: `close`, `open`, `resume`, `resolve`, `complete`,
  `reverse`, `end`, `leave`, `test`, `fire`, `scale`, `star` and `post` are not
  vocabulary words, as they are also common read nouns; each lists the objects
  it acts on and the objects it reads
  (`granttrace.scan_safety._HOMOGRAPH_ACTION_OBJECTS`, `_HOMOGRAPH_READ_OBJECTS`).
  With an object it acts on, such a word is an action anywhere in a path piece
  or an identifier (`close-ticket`, `chat.postMessage`, `closeTicket`,
  `closeaccount`, `Tickets_Close`) and in prose as an imperative or third-person
  verb with a determiner or such an object ("Resolve an incident", "Permanently
  closes the account"; "Resolve a hostname" reads). In identifiers and paths `open`
  acts on a single object (`openTicket`) and reads as an adjective with a plural
  (`openTrades`, `openOrders`); in prose it also acts on plural objects when used
  as a verb — in the third person, after an `-ly` adverb, or before a determiner
  ("Opens all tickets", "Opens tickets", "Open all tickets"), while bare plural
  noun phrases ("Open tickets for the account") remain reads. Alone,
  or at the end of a short piece, it is an action in the last path segment or
  the one before it (`/accounts/{id}/close`, `/tickets/close/{id}`,
  `close.json`), unless in `read_only_risk()` the operation's operationId or
  summary leads with a read action and names the word
  (`readAppsV1NamespacedDeploymentScale`, "Check if a gist is starred",
  `getCandidateResume`) or pairs it with an object it reads (`resolveHostname`).
  Under `classify_read_operation()`, such a metadata clearance
  (`specification_metadata_clearance`) still requires read evidence in the
  operationId itself (with no write veto in the summary, or an operationId that
  pairs the word with an object it reads); a summary alone leaves the operation
  UNKNOWN. A plural, a noun compound, or a read action, test, timing word or
  number before it make it a read (`/posts/{id}`, `closePrice`, `test-results`,
  `leave-requests`, `get-post-comments`, "100% complete"). The value of an
  action switch in a query string or a declared read-only POST body
  (`action`, `op`, `command`, `mode`...) is read the same way: with an object
  it acts on it names a write (`?action=openTicket`, `{"op": "closeAccount"}`);
  alone it is a state filter and is sent (`?mode=open`, `?status=closed`), as
  is an object it reads (`?action=openOrders`).
* A singular noun-homograph resource name followed by an identifier
  (`/refund/{id}`, `/run/{id}`, `/checkout/{id}`) clears `read_only_risk()`
  when the operationId or summary leads with a read action and names it
  (`getRefund`, "Retrieve a refund"), and is READ under
  `classify_read_operation()` when the operationId carries consistent read
  evidence (refused otherwise). Metadata never clears a vocabulary action in
  any other position (`/payments/{id}/refund`), a synthesized operationId
  (`get_/refund/{id}`) is no evidence, and nothing is cleared for a declared
  read-only POST.
* A concrete path keeps such a cleared literal only when it routes to the
  documented template whose metadata cleared it, with the same literal in the
  same segment: `granttrace.scan_safety.read_clearance()` names those templates and
  `concrete_path_risk()`, `concrete_request_risk()` and `HttpTransport` take
  them as `read_clearances`. A template's metadata never clears a value
  filled into it (`/gists/close/star` is refused). A concrete path is decided
  as the path it is: one that equals a documented, cleared literal template
  gets that template's decision whichever template produced it (a sibling
  `{view}` filled with `close` is sent as `/accounts/{id}/close` would be),
  and without clearances every such path is refused.
* A short vocabulary verb (four letters or fewer) written in one case together
  with an object from a closed list is that verb and its object (`payinvoice`,
  `runjob`, `dropall`, `stopall`, `initdb`; the objects are
  `_SHORT_OBJECTS`); anything else that begins with a short verb is an
  ordinary word (`payload`, `runtime`, `address`, `stopwatch`, `runbook`,
  `dropdown`, `lockfile`).
* In a path piece of three or more words, a vocabulary word after an action
  modifier (`bulk`, `mass`, `batch`, `do`, `force`) or before a listed object
  is the piece's action (`bulk-delete-users`, `do-refund-now`,
  `user-delete-all`), unless a read action, a test, timing or version word
  comes first, or a metadata or record noun ends the piece
  (`get-user-logout-url`, `pre-delete-hooks`, `user-delete-requests`).
* Further write prose: a manner adverb (`permanently`, `immediately`,
  `forcibly`...) before a verb with a bare object ("Permanently deletes jobs
  older than 30 days"), a clearing verb in the third person ("Purges cached
  entries"), a modifier before an action ("Force logout of all users", not
  "Bulk delete status"), a destructive noun before "of" ("Deletion of stale
  sessions", not "Deletion status of a job" or "History of deletions"), and,
  as a whole summary, a one-word imperative title ("Logout", "Shutdown"; noun
  titles such as "Run", "Refund" or "Ban" read) or a short noun-then-action
  title ("Session logout", "Cache purge"; "Job run", "Payment refund" and
  "Price change" name an event).

## Writes

`HttpTransport` sends GET, HEAD and POST under its base request and
concrete-path rules (plus any `read_guard`, `post_guard` and `request_guard`
configured on the instance; `APISentinelAuditor` installs all three). Every other
valid method is refused (`safety_signal: write_authorization`,
`policy_layer: transport_base`) unless `send()` receives a
`WriteAuthorization(method, url)` that names exactly the canonical method and
the URL urllib sends. An authorization:

* cannot name GET, HEAD or POST, and a read request that carries one is
  refused;
* is used by the first request it lets through, also when that attempt then
  fails, and is not used by a request that is refused for another reason;
* cannot be copied, deep-copied or pickled (`TypeError`): create one per
  request;
* relaxes no other rule: method-override headers and the request guard still
  apply, and a query string or body that overrides the write's own method
  (`?_method=DELETE` on a PATCH) is refused (`safety_signal: method_override`).

`APISentinelAuditor._http_request` creates one for a PATCH or PUT only when
every gate the CLI uses for writes holds: write tests are enabled, the URL is
below the target and its path, as sent and once decoded, routes only to
allowlisted operations of that method, it asks for no other method, and the
auditor has independent state authority (only the built-in demo has one). Any
other non-read method is refused. A POST is sent only when the path as sent
and the path once decoded are each owned only by documented operations declared
`read_only: true` whose metadata passes the read-only checks (the owners of a
path are the matching templates with the fewest parameters; `safety_signal:
post_read_only_declaration`); the declaration is read when the request is
made. The transport refuses an encoded slash or backslash in any POST path
(`path_ambiguity`).

## Target base path

The target's own path is operator configuration, and every request is sent
below it. **Every segment** is read with the same rule: when any segment names
an action (`http://host/admin/impersonate`, `http://host/x4/delete-all/api/v1`,
`http://host/x5/admin/reset/v2`), the auditor refuses the target and the
transport refuses every request below it (`safety_signal: target_path`)
before anything is sent. A segment that ends with a service word
(`/upload-gateway`, `/payments-api`) is a service name, not an action.

The operator can authorize such a target:

* `--allow-action-target-path <target path>` (Python API:
  `allow_action_target_path="<target path>"`, transport:
  `allow_action_base_path="<target path>"`) authorizes exactly that path, and
  a target whose path differs (`/x4/delete-all` for `/x4/delete-all/api/v1`) is
  still refused. This is the recommended form.
* The flag without a value (`allow_action_target_path=True`) authorizes the
  configured target, whatever its path.

The authorization covers the target base path only: every operation path, query
string, body and method below it is still checked (`GET /items/{id}/delete`
stays refused below an authorized `/x7/delete-all`). The plan and the JSON
report record it as `target_path_authorization` (`authorization_source:
operator_authorization`, `scope: exact_path` or `configured_target`, the
positions of the action segments, never their text), and the console says that
the target was authorized. A segment that is a bare action homograph (an API
Gateway stage named `test`) is not refused; it is reported as a warning
(`granttrace.scan_safety.target_path_warnings()`, the plan's `target_warnings`,
`granttrace validate --target` and the console) with its position, a fixed text
and the signal `target_path_homograph`.

## Query strings and bodies

A read request's query string and a read-only POST body are checked for write
switches: a GraphQL mutation, an action, `op` or `mode` naming a write
(including namespaced runs such as `jobs:run` and two-word actions such as
`user.log_out`; dry-run spellings are not runs), a method override to a
state-changing method (every method the IANA HTTP Method Registry lists as not
safe, plus PURGE; in a query string also POST, as the override header has
always been read; safe methods are not overrides), a true write flag, or a
dry-run switch turned off. A GraphQL `operationName` names the operation's
action unless the request's document has no mutation and has a query or
subscription operation of that name. A body is checked as the JSON it is sent as.

## Refusals

A refusal is reported, never sent:

* `HTTPResult.refusal = {"safety_reason", "safety_signal", "policy_layer"}`,
  with `error` equal to the reason. A result with an `error` and no `refusal`
  is a transport failure.
* A record decided on a refused request records `safety_refusals` (how many
  of the observations it depends on were refused), `policy_layer` and
  `safety_signal` in its evidence. It never concludes SECURE, PUBLIC or
  AUTHORIZED; such a decision becomes ERROR, the verdict a refused observation
  already produces. A refusal before any request (the detectors' own
  pre-checks) is SKIPPED with `reason_category: safety_policy`.
* One batch of Owner, Visitor and Anonymous observations is shared by several
  records: BOLA, BROKEN_AUTH, BFLA, BOPLA_EXPOSURE, the BOPLA property records,
  and the RBAC role records, which reuse the batch's Anonymous observation. The
  built-in detectors name the observations each record is decided on
  (`owner`, `visitor_cross`, `visitor_self`, `anonymous`, and `privileged_role`
  and `role` for RBAC probes). Every record whose decision uses a refused
  observation gets the refusal, not only the first one written, and lists the
  refused observations in `refused_observations`. A record of the same batch
  whose decision does not use it keeps the verdict its sent observations
  support and carries `shared_observation_refused: true` and
  `refused_shared_observations`.
* A record that does not name its observations (a detector that does not say
  what it read) is decided on every refusal of its batch. A batch ends at the
  next request after a record, or when a new check starts, so a refusal never
  reaches another check, endpoint or identity's role probe.
* This covers requests the read-only policy refused. A response, including a
  401 for a credential that has expired or a gateway rejection, is evidence
  the detectors weigh, not a refusal (see Known limits).
* Reasons are fixed texts. No key, value or credential is ever echoed.

## Known limits

* No request check can prove that an operation has no side effects. READ
  rests on the specification's own words, which are untrusted: a server whose
  `getReport` operation also deletes a cache is read as READ. An operator
  authorization (`operator_authorization`, `operator_blanket`) is the
  operator's decision, not GrantTrace's, and a metadata clearance
  (`specification_metadata_clearance`) is untrusted semantic evidence; the
  plan and the report list every operation allowed on either.
* A POST declared `read_only: true` whose operationId, summary and description
  consistently describe a read is READ even when the server writes (M5 in the
  round-three review). The declaration is the operator's: declare only POSTs
  known to read, and check `read_authorization` in the report.
* The vocabulary is heuristic and cannot recognise every side effect of an
  unknown API. A read endpoint whose path or documentation names an action in
  words outside the vocabulary and the action-homograph tables, a homograph
  with an object outside its list and no determiner, a homograph in an earlier
  path segment (`/close/{id}/confirmation`), or a write described in the
  passive voice or with an adverb outside the listed manner adverbs is not
  recognised. Review the plan (`granttrace plan`) before scanning a shared or
  production target.
* A side-effect word counts in a GET/HEAD identifier only in its base form:
  an identifier that starts with its inflected form (`refundsPayment`,
  `purgingCache`) is read as a noun. In prose, an inflected side-effect form
  without a determiner, other than a clearing verb ("Refunds issued last
  month"), and an action after a noun in a summary of more than four words are
  not recognised.
* An action is recognised at the start of a piece, at the end of a two- to
  four-word piece, after a conjunction, as the method part of a namespaced
  operationId, and inside a piece of three or more words after an action
  modifier or before a listed object; elsewhere inside a longer piece it is
  not (`user-logout-now-please` is, `user-logout-page` is not).
* A word written in one case is split after a verb of five or more letters,
  and after a shorter verb only before an object of `_SHORT_OBJECTS`
  (`payinvoice` is refused, `payrent` and `runbackup` are not recognised). A
  continuation after -d, -ed, -s or -r is not split, because it cannot be told
  from a verb and its object (`deletedocument` is "delete document"), so a
  single-case adjective compound such as `deleteditems` or `confirmedorders`
  is refused (SKIPPED with `reason_category: safety_policy`); its camelCase
  spelling is read.
* Conservative readings refuse some read endpoints. An action homograph in a
  path's last segment or the one before it, without read evidence in the
  operationId (and no write veto in the summary) that names the word or pairs it
  with an object it reads: `GET /gists/{id}/star`,
  `GET /dns/resolve`, `GET /candidates/{id}/resume`, `GET /geocode/reverse`,
  `GET /employees/{id}/leave`, `GET /quotes/{id}/close`, `GET /reports/open`,
  Slack `auth.test`,
  `/api/test`, `/post/{id}`; a transport built without the specification
  refuses every such concrete path. A singular resource named after a
  noun-homograph word without such read evidence (`/refund/{id}`,
  `/run/{id}`, `/checkout/{id}`); read checks and downloads named with a
  vocabulary word, which metadata never clears (GitHub
  `GET /repos/{owner}/{repo}/pulls/{n}/merge`, GitLab
  `GET /projects/{id}/repository/archive`); verification and transformation
  endpoints (`/tokens/verify`, `/images/{id}/rotate`); `refresh-tokens` (also
  an imperative); a clearing verb with any following noun (`/purge-schedule`,
  `/drop-zones`); `/reports/report-withdraw` and a value such as `fun-run`
  (an action after a noun); and a path character that NFKC expands into a
  separator look-alike (`½`). These are SKIPPED, never sent; authorize a
  confirmed read in `read_authorizations`, add read evidence to the operationId
  (without a write summary), or use `parameter_values` to select another value.
* A read verb that a generator derives from the HTTP method and puts at the
  start of the operationId counts as read evidence. Examples: drf-spectacular
  with `OPERATION_ID_METHOD_POSITION = "PRE"` writes `list_<path tokens>` and
  `retrieve_<path tokens>`. FastAPI's lowercase method suffix (`..._get`) is
  stripped and does not count; the default drf-spectacular suffix
  (`..._retrieve`, `..._list`) counts only under the path-words rule above.
  With the prefix form, a GET whose
  path names an action outside the vocabulary (`retrieve_users_nudge` for
  `GET /users/{id}/nudge/`) is READ.
* Values in data positions are data, as query values are; a handler that
  dispatches on a parameter value is outside what a request check can see.
* `HttpTransport` cannot see the operator's `read_only` declarations itself.
  The auditor gives its transport a fixed `post_guard` that checks them, and
  checks them again in its own request path with methods a subclass cannot
  override, so overriding `_request_risk`, `_transport_request_risk` or
  `_post_declaration_risk` does not open an undeclared POST. A transport built
  directly without a `post_guard` sends a POST whose path names no action and
  whose body asks for no write. None of this defends against arbitrary code
  running in the same Python process, which can replace these classes.
* After NFKC normalization, look-alike letters are folded only for the
  Cyrillic, Greek and Armenian letters listed in
  `granttrace.scan_safety._CONFUSABLES`; other confusables are read as written.
* Code that calls `HttpTransport` directly, without the auditor, gets the
  base policy only: it has no specification, so there is no route ownership and
  no READ/UNKNOWN decision unless a `read_guard` is supplied, and a path
  homograph is refused unless `read_clearances` name it. The read-only
  guarantees above are those of the CLI and of `APISentinelAuditor`.
* Authentication failures are not policy refusals, and a denial is evidence of
  authorization only when the server accepted the credential. Without a valid
  Visitor own-resource baseline in the same batch (collection BOLA, BFLA, the
  RBAC role probes and the Visitor's BOPLA field rules), a Visitor or role
  request answered with an explicit credential rejection — HTTP `401`, a JSON
  denial envelope carrying business or status code `401` (such as
  `200 {"code": 401}` or `200 {"code": 401, "message": "token expired"}`), a
  recognized complete authentication-failure message (such as
  `"Token expired"`, `"invalid token"`, `"Unauthenticated"`,
  `"Authentication credentials were not provided."`,
  `"Token has been revoked"`, or `"令牌已过期"`), or an RFC 9457 problem detail
  whose `title` is a recognized authentication-failure message — or with the
  denial Anonymous received (the same status and body, apart from per-request
  tracing members such as `request_id`, `trace_id` or `timestamp` in a clean
  JSON denial or RFC 9457 problem body), is INCONCLUSIVE
  (`reason_category: missing_baseline`, `subject_denied_with_401` or
  `subject_denial_same_as_anonymous`). For backward compatibility (and to keep
  the evidence-redaction allowlist stable), `subject_denied_with_401` retains
  its legacy name and means "the credential was rejected" across all recognized
  credential-rejection signals above, not exclusively HTTP `401`. Where such a
  baseline is valid (object BOLA, BFLA on an object operation and the Visitor's
  field rules there), it excuses a non-credential-rejection denial equal to
  Anonymous's, but a Visitor request answered with 401 is INCONCLUSIVE whatever
  its own-resource baseline shows (`subject_denied_with_401`), and the same
  applies to every other explicit credential-rejection signal above. The
  auditor sends a batch in the order Owner, the Visitor's cross-resource
  request, Anonymous, the Visitor's own-resource baseline: a credential that
  expires between the two Visitor requests fails the baseline and leaves the
  check INCONCLUSIVE. A valid baseline shows only that the credential was
  accepted for that later request, not for the cross-resource one, for example
  when the own-resource endpoint checks no credential or the token was not yet
  valid when the cross-resource request was sent. Remaining limits: if a server
  rejects an expired or invalid credential using a response treated as an
  authorization denial — such as an empty `403` body, `403 {}`, `Forbidden`,
  `Unauthorized`, `Access denied`, or `未授权` — and that denial differs from
  what Anonymous receives or occurs with a valid own-resource baseline, it can
  still read as an authorization decision and may conclude `SECURE`. Completely
  unrecognized `403` messages outside GrantTrace's denial vocabulary yield
  INCONCLUSIVE (without `subject_denied_with_401`). An API that gives Anonymous
  and a forbidden, authenticated identity the same denial leaves the checks
  without that baseline INCONCLUSIVE. Conversely, on a `2xx` business response,
  if an envelope-level field (`status`, `message`, `reason`, `detail`,
  `description`, `msg`, or `error` at top level or under a wrapper such as
  `data`/`result`) has a complete value equal to a recognized denial phrase
  (such as `"Unauthorized"`, `"invalid credentials"`, `"unauthenticated"`,
  `"expired credentials"`, or `"token revoked"`), GrantTrace classifies the
  response as a denial rather than valid data, which can downgrade a real
  unauthorized exposure from `CONFIRMED` to `INCONCLUSIVE` (a false negative,
  never `SECURE`).
* Owner, Visitor and roles may share a gateway key that Anonymous does not
  carry only when `identity_isolation.shared_gateway_headers` authorizes it;
  otherwise the configuration is refused. The gateway can reject Anonymous for
  the missing key, so on an operation where the Owner sends the key, BROKEN_AUTH
  and the Anonymous BOPLA field rules are INCONCLUSIVE instead of SECURE
  (`anonymous_without_shared_gateway_header`): whether such an operation
  requires a per-identity credential is not tested. GrantTrace does not verify
  that the backend identifies callers by their own credential; the console, the
  reports and the dry-run plan mark such a scan with
  `"backend_identity_binding": "unverified"` under `identity_isolation`.
