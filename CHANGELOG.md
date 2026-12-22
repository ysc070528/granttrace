# Changelog

## 3.0.0 - TBD

GrantTrace now has one command per step (`init`, `validate`, `plan`, `scan`,
`diff`, `demo`), a scan needs an explicit target, credentials can come from
environment variables, drf-spectacular read operations are recognized, and the
repository is also a GitHub Action. All code lives in the `granttrace`
package. From this release on, GrantTrace follows Semantic Versioning; see
[CONTRIBUTING.md](CONTRIBUTING.md#versioning). Detection rules, verdicts and
the report formats are unchanged apart from the read classification and
credential-rejection handling below.

### Security

- **Non-401 credential-rejection signals no longer conclude `SECURE`.**
  Previously (affecting `2.8.0` and `2.8.1`), only HTTP `401` or a denial
  identical to Anonymous's was treated as an unaccepted credential. When a
  target API rejected an expired, revoked or invalid Visitor or role
  credential with an HTTP `200` JSON envelope carrying business code `401`
  (for example `{"code": 401, "message": "token expired"}`) or an HTTP `403`
  carrying an authentication-failure message (such as `"Token expired"` or
  `"invalid token"`) that differed from Anonymous's denial, BFLA, RBAC,
  Visitor BOPLA, non-object BOLA and object-level BOLA with a valid
  own-resource baseline could report `SECURE`, allowing an expired role token
  to make a previously confirmed RBAC finding appear `RESOLVED` in
  `granttrace diff --fail-on-new --fail-on-coverage-decrease`.
  Authentication-failure patterns and authorization-denial patterns are now
  separated: explicit credential rejections (HTTP `401`, JSON denial envelope
  business/status code `401`, and authentication-failure messages such as
  token missing/invalid/expired/revoked, invalid/expired credentials,
  authentication required/failed, and unauthenticated/not authenticated) are
  always reported as `INCONCLUSIVE` (`reason_category: missing_baseline`,
  `decision_evidence.subject_denied_with_401: true`) regardless of any
  own-resource baseline. The legacy flag name `subject_denied_with_401` is
  retained for backward compatibility (and evidence-redaction allowlist
  stability) and means "the credential was rejected", not exclusively HTTP
  `401`. Genuine authorization denials (`403 Forbidden`, `200 {"code": 403}`,
  `insufficient permissions`, `access denied`,
  `not authorized to access this resource`) continue to conclude `SECURE`
  (note that bare `"Not authorized"` remains `INCONCLUSIVE`, as in prior
  versions).
  - **Affected historical versions:** `2.8.0`–`2.8.1`.
  - **Compatibility impact:**
    - Scans against APIs returning non-401 credential-rejection envelopes or
      authentication-failure `403` bodies now report `INCONCLUSIVE` instead of
      `SECURE` for affected checks; when comparing against earlier baseline
      reports with `granttrace diff`, conclusive coverage may decrease until
      valid credentials are supplied.
    - When `Anonymous` receives one of the newly recognized
      authentication-failure phrases (such as `"Unauthenticated"` or
      `"Token has been revoked"`), some `BROKEN_AUTH` and `BOLA` checks (where
      a valid Visitor receives a distinct authorization denial) move from
      `INCONCLUSIVE` (or `LOW_SUSPICION`) to `SECURE` (`SECURE_ENFORCED` for
      object BOLA).
    - On `2xx` business responses, if an envelope-level field (`status`,
      `message`, `reason`, `detail`, `description`, `msg`, or `error` at top
      level or under a wrapper such as `data`/`result`) has an exact full-value
      match to a newly added phrase (such as `"unauthenticated"`,
      `"expired credentials"`, or `"token revoked"`), GrantTrace classifies it
      as a denial rather than valid business data, which can downgrade a real
      unauthorized exposure from `CONFIRMED` to `INCONCLUSIVE` (a known
      pre-existing envelope-matching limitation widened by the new vocabulary,
      tracked for `3.0.1`; it never reports `SECURE`).
  - **Remaining limits:** If an API rejects an expired or invalid credential
    with a response treated as an authorization denial (such as empty `403`,
    `403 {}`, `Forbidden`, `Unauthorized`, `Access denied`, or `未授权`) that
    differs from Anonymous's denial or occurs with a valid own-resource
    baseline, it can still be treated as an authorization denial and may
    conclude `SECURE`. Unrecognized `403` messages outside the denial
    vocabulary remain `INCONCLUSIVE`.
- **The scanner's own credentials are redacted from reports and their digests in
  the listed echo forms, with or without `--include-sensitive-evidence`
  ([#125](https://github.com/ysc070528/granttrace/issues/125)).**
  Previously, with `--include-sensitive-evidence`, the HTML and JSON reports
  kept the credentials GrantTrace was configured to send wherever they
  appeared: echoed by the server in response bodies (raw, URL- or
  form-encoded, JSON-escaped, base64, nested, as a JSON number or in a
  non-JSON body) and in evidence URLs such as `evidence.target_url` and
  `findings[].target_url` when a credential-named parameter (for example
  `api_token`) was sent in the query. Without the option, base64-encoded
  echoes of a credential and the decoded `user:password` (and password) of an
  HTTP Basic credential were also kept. In both modes, the SHA-256 recorded
  with each response (`sha256`) and the digest that replaced an omitted body
  were taken over the raw response, so a report kept an unsalted digest of
  every response that echoed a credential; for a short or predictable
  response, such as one that echoes an HTTP Basic password, that digest lets a
  low-entropy credential be confirmed offline. Tokens (any scheme),
  authentication headers (credential-like names, `apiKey` header schemes,
  `auth_header_names`, every role header), session cookies, credential-named
  parameter and body values and `${NAME}` values are now redacted in both
  modes in all of these forms, at the evidence boundary and once more by the
  report writer, and both digests are taken after they are replaced. A token
  of a scheme other than Bearer, Basic and Token is also matched without its
  scheme word, and a JSON response whose `\uXXXX` or `\/` escapes spell a
  credential is digested in its redacted, canonical JSON form. Percent-encoded
  echoes are recognised whichever characters the server's encoder escapes:
  JavaScript, Java, PHP, .NET, Go and Python differ in `!*'()~` and `/`, so a
  password such as `Spring@2026!` was kept in the form that
  `encodeURIComponent` gives it. A cookie that is sent percent-encoded, such as
  the `s%3A...` session of Express, is also recognised where the server echoes
  what it decodes to; default reports kept that in clear text. The option still
  keeps response bodies, personal data, sensitive-looking fields and ordinary
  query values.
  SARIF output and cURL templates were already free of credentials. The
  option's `--help` and
  [docs/advanced.md](docs/advanced.md#report-privacy-and---include-sensitive-evidence)
  now say what it keeps and how to store such reports.
  - **Affected historical versions:** `2.7.1`, `2.8.0` and `2.8.1` were
    measured (published PyPI wheels and tagged sources), for the clear-text
    forms and for the digests, and from their tagged sources for the
    percent-encoded echoes and the decoded cookie; earlier releases with the
    option are expected to behave the same and were not tested.
  - **Compatibility impact:** reports written with the option show `[REDACTED]`
    where a configured credential was echoed, and `api_token=%5BREDACTED%5D`
    style values in evidence URLs. The `sha256` of a response that echoed a
    configured credential, and the digest of such an omitted body, is now the
    digest of the redacted text: it no longer matches the bytes received or
    earlier reports; for a JSON response whose escapes spelled a credential it
    is the digest of the redacted JSON re-serialized with sorted keys. A
    response without credentials keeps the digest of the bytes received.
    Verdicts are unchanged. The sanitizer functions in `granttrace.evidence`
    accept a `credential_values` keyword (values redacted even with
    `include_sensitive=True`), and `redact_credentials()`,
    `evidence_body_sha256()` and `sanitize_record()` are new.
  - **Remaining limits:** base64 forms, the parts of an HTTP Basic credential
    and what a percent-encoded cookie decodes to are matched from 8 characters
    on, and so are a token's value after a scheme word other than Bearer, Basic
    and Token and the value of one cookie of a `Cookie` header (from 4 when its
    name identifies a credential); `\uXXXX` and `\/` escapes are decoded only
    where a body is parsed as JSON; a credential the server hashes, encrypts,
    truncates or embeds in a larger encoded block is not recognised; a
    configured value whose name does not identify a credential (such as
    `tenant` or `signature`) is business data and is kept with the option.
    Reports are written with the process's default file permissions. Reports
    written by earlier releases can contain these credentials: in clear text
    with the option, and as base64, percent-encoded or decoded echoes without
    it; in both modes they can hold digests of responses that echoed them.
    Delete such reports or rotate those credentials.
- **Default reports redact values that touch Chinese or other non-ASCII text.**
  An e-mail address, a JWT, a `Bearer` or `Basic` value, a `password=` style
  assignment or a URL directly next to such a character, as in
  `我的邮箱是alice@example.com` or `默认password=...`, was kept: the patterns
  counted the character as part of the word. They now end a word at every
  non-ASCII character, and an assignment may use a full-width `：` or `＝`.
  Known credentials do not depend on these patterns. `2.7.1`, `2.8.0` and
  `2.8.1` were measured and are affected: their default reports of such APIs
  can contain these values.

### Upgrade notes

- **A scan needs `--target`.** A scan without it used
  `http://127.0.0.1:8080`, the address of the bundled mock; it now stops with
  exit code 2 and sends nothing. Add `--target` to scripts that relied on the
  default. `plan` (and `--dry-run`) still works without it.
- **Python 3.10 or newer.** Python 3.9 is no longer supported.
- **Modules moved into `granttrace`.** The top-level `core` package, the
  `api_sentinel` module and the `mock_server` package are gone: use
  `import granttrace` (`granttrace.GrantTraceAuditor`, `granttrace.ConfigValidator`,
  `granttrace.main`) or the modules under `granttrace.*` (`granttrace.auditor`,
  `granttrace.cli`, `granttrace.mock_server`, ...). The console command
  `granttrace` and `python -m granttrace` are unchanged.
- **Repository layout.** The mock's `openapi.json` and `config.example.json`
  moved from the repository root to `examples/mock-server/` (as `openapi.json`
  and `config.json`); start the mock with `python -m granttrace.mock_server`.
  `test_suite.py` was removed; run `python -m pytest`.
- **More GET operations are read by default.** A drf-spectacular style
  `<path words>_list` / `<path words>_retrieve` operationId on a GET or HEAD is
  now read evidence when every word before the suffix is a word of the
  operation's own path (`operation_id_framework_read_action`). Scans of such
  APIs send these reads without `read_authorizations`; every write signal still
  vetoes them. Review the plan before the first 3.0 scan of such an API: in the
  NetBox 4.7.6 snapshot, 304 of 307 GET operations move from `UNKNOWN` to `READ`
  and none of the `WRITE` operations moves. Existing `read_authorizations`
  entries for them keep working.
- **Ambiguous and unusable input is an error.** Some inputs were accepted while
  a part of them was ignored, so a scan could look complete and test less than
  the files describe. These now stop with exit code 2 before any request:
  - a repeated key in the configuration, in the specification or in a local
    document it references (JSON and YAML). Only the last value counted: a path
    written twice lost the operations of its first entry, and a second
    `members` list replaced the first one. The message gives the line and
    column. In a remote document, the reference stays unresolved and its
    operations are `INCONCLUSIVE`;
  - a specification file without an `openapi` or `swagger` field, which was
    read as a specification without operations;
  - a path item whose `$ref` is circular or does not lead to an object, which
    was left out of the plan and the report;
  - a token or header value with characters outside ISO-8859-1. An HTTP header
    cannot carry them, so every request ended in `ERROR`
    (`UnicodeEncodeError`).
- **The 2.x flags still work.** `--init-config`, `--validate-config` and
  `--dry-run` behave as before; new scripts should use the commands. See
  [Upgrading from 2.x to 3.0](docs/advanced.md#upgrading-from-2x-to-30).

### Added

- Commands: `granttrace init --spec SPEC CONFIG.json`, `granttrace validate`,
  `granttrace plan` and `granttrace scan`, next to the existing `diff` and
  `demo`. Each command has its own `--help` and accepts only the options that
  apply to it, so an option meant for another command is a usage error instead
  of being ignored. The console guidance of `init`, `validate` and `plan`
  prints the new commands.
- Credentials from environment variables: any string under `identities` may
  contain `${NAME}` references, resolved when the configuration is loaded by
  `validate`, `plan` and `scan`, before validation and before any request.
  `$${` writes a literal `${`. An unset or empty variable stops the run with
  exit code 2; messages name the variable and the configuration path, never a
  value, and the console lists the variables read, by name. Resolved values are
  redacted like any other credential. `config.schema.json` describes the
  syntax.
- A GitHub Action (`action.yml`): `uses: ysc070528/granttrace@v3.0.0` with
  `args` (any GrantTrace command line, split like a POSIX shell without
  expansion), optional `version` (install that release from PyPI instead of the
  action's own checkout) and `python-version`; the `exit-code` output carries
  GrantTrace's exit code. Inputs reach the shell only through environment
  variables. Example: `examples/github-actions/granttrace-scan.yml`.
- At the end of a scan, the console lists the confirmed findings, the results
  that need review with a short reason code, and the number of operations not
  tested by reason (operation keys and fixed codes only).
- `granttrace init` says how many GET/HEAD operations have no read evidence;
  the checklist lists them in `read_authorization_review`.
- `import granttrace` exports `GrantTraceAuditor` (an alias of
  `APISentinelAuditor`), `ConfigValidator` and the validation result types,
  `build_argument_parser`, `main` and `__version__`, loaded on first use.
- English versions of the configuration guide, the command-line reference, the
  BOPLA, parameter serialization and business scenario documents and the
  Windows portable guide; the Chinese versions moved to `*.zh-CN.md`.
- `examples/mock-server/README.md`, and a versioning policy in
  CONTRIBUTING.md.
- CI runs the tests on Python 3.10 to 3.14 and on macOS and Windows.

### Changed

- The write-test options `--allow-write-tests` and `--write-endpoint` are no
  longer listed in `--help`; they are still accepted by `plan` and `scan` and
  behave as before (external PATCH / PUT still stop before any write).
- `python -m granttrace` and the `granttrace` command no longer import
  top-level modules named `core` or `api_sentinel`, so they work in a
  directory that has its own `core/` package.
- The single-operation sample in `examples/first-operation/` names its
  operation `order_details`, which stays `UNKNOWN` under the new rule, so the
  first-operation guide still shows an operation to authorize.
- The Windows portable verification runs the offline plan with
  `granttrace.exe plan`.
- `granttrace demo` and the mock server no longer look up their own host name
  when they start: the standard library's HTTP server does a reverse DNS
  lookup of the bound address, which a loopback server does not need.
- The README is shorter: the safety section links to the read-only request
  policy for the exact rules.

### Fixed

- A path parameter whose configured array or object holds only empty strings is
  refused, as an empty string already was. It was serialized to an empty path
  segment, so the check of one resource could request the collection.
- A configuration file may start with a UTF-8 byte order mark, as Windows
  PowerShell 5.1 and some editors write it; the specification loader already
  accepted one.
- `plan` and `scan` warn when the specification declares no operation.
- A configuration nested too deeply for the JSON parser stops `plan` and `scan`
  with an error message instead of a traceback.
- A response that contains a long text without a break, such as percent-encoded
  text or a run of `/`, no longer stalls the scan. Redacting it took quadratic
  time, an estimated ten minutes to an hour for 1 MiB (the default response
  limit), and now takes about a second or less.
- The commands in the remote reference guide lacked the `--target` a scan needs.
- The plan and the role matrix list every operation of a large specification.
  Limits meant for the evidence of one result were applied to all operations
  together: `plan` ended after 100 operations with `[ITEM_LIMIT]`, and the role
  matrix of the HTML and JSON reports stopped after about 1,000 values, for
  example after 24 operations with five roles. The results of a scan were
  complete.
- Test accounts called `owner` and `visitor` no longer cost a report part of
  its evidence. A configured credential or personal value was also replaced in
  the report's own field names, so that `evidence.owner` and `evidence.visitor`
  both became `evidence.[REDACTED]` and one of the two was lost, and `us`
  turned `status` into `stat[REDACTED]`. Values shorter than 8 characters no
  longer change the field names, nor the names of the operations in the plan
  and the role matrix.
- Cookie settings no longer blank out the evidence. A `Cookie` header copied
  from a browser often holds settings such as `lang=en; cookie_consent=1` next
  to the session. Each of their values was redacted wherever it occurred, so
  `open` was reported as `op[REDACTED]` and a count of `1` as `[REDACTED]`; an
  API key that ends with `==` did the same to every `=`. The value of one
  cookie is now matched on its own from 8 characters on, or from 4 when the
  cookie's name identifies a credential (`session`, `token`, ...); a cookie
  that the specification declares as a credential is matched whatever its
  length.

## 2.8.1 - 2026-12-02

### Added

- HTML reports now render in **English by default**, with `--report-lang zh-CN`
  available for Simplified Chinese (`--report-lang {en,zh-CN}`).
- Added `--quiet` (`-q`) to suppress the ASCII banner and `--trust-env-proxy` to
  opt into `HTTP(S)_PROXY` environment variables (`HttpTransport` now ignores
  ambient proxy environment variables by default).
- Added a `granttrace` Python package shim (`import granttrace`,
  `python -m granttrace`) and `py.typed` markers while preserving
  `api_sentinel` and `core` imports for `2.x` compatibility.
- SARIF rules now include `helpUri`, `defaultConfiguration`,
  `properties["security-severity"]`, and deterministic secret-free
  `partialFingerprints["granttraceFindingKey/v1"]`; HTML reports include an
  offline `Content-Security-Policy` (`default-src 'none'`) with a matching
  inline script SHA-256 hash.

### Fixed

- Fixed PyPI `sdist` test completeness (`MANIFEST.in` now includes
  `tests/snapshots/` and `packaging/windows/`, and repository-only workflow
  tests skip cleanly outside a Git checkout).
- Fixed `--dry-run` writing the ASCII banner to `stdout` instead of `stderr`,
  and set `prog="granttrace"` with `allow_abbrev=False` on CLI parsers.
- Fixed `UnicodeDecodeError` ordering in `--validate-config`, role `id` /
  `parameters` validation and RFC 9110 header/control-character checks in
  `core/config_validation/identities.py`, and JSON boolean-vs-integer comparisons
  in `core/generator.py` and `core/diff.py`.
- Fixed `core/remote_refs.py` port `:0` / invalid port handling, schemeless
  `user:secret@host` redaction in `sanitize_ref_url()`, IPv6 literal `Host`
  headers, `RemoteRefConfig(allow_loopback_for_testing=True)` direct construction,
  and wall-clock streaming read deadlines in `HttpTransport`.
- Fixed HTML report and cURL template wording for `BOPLA_EXPOSURE`, `RBAC` role
  matrix findings, and authoritative `MASS_ASSIGNMENT` `SECURE` results.

## 2.8.0 - 2026-12-02

Scans send only what they can show to be a read, identities must stay
distinguishable to the server, and two scan reports can be compared offline,
with an optional security regression gate for CI. Before any request, a scan
now refuses read operations without read evidence, configurations whose
identities share a credential header, and targets whose path names an action:
read the upgrade and compatibility notes before upgrading from 2.7.1.

### Upgrade notes

- A configuration whose identities send the same value in a header that can
  identify the caller now fails validation and construction (exit code 2,
  nothing sent). Give each identity its own value, or, for a genuine
  application-level gateway key, declare it in the specification together
  with a per-identity credential on every operation and list it in
  `identity_isolation.shared_gateway_headers`. Do not drop the header from
  the visitor instead: a request the gateway rejects for a missing key can read
  as an authorization denial.

### Compatibility

- A scan of a specification whose read operations have no operationId, or one
  that does not lead with a read verb, now skips those operations
  (`SKIPPED`, `reason_category: safety_policy`, `safety_signal:
  unverified_read`) until they are authorized; review the dry-run plan's
  `read_authorization` record or the `--init-config` checklist.
- This includes specifications generated by drf-spectacular (Django REST
  framework), which name reads `<resource>_list` and `<resource>_retrieve`
  with the verb at the end: every such GET is `UNKNOWN` (NetBox 4.7.6: 0 of
  307 GET operations are read by default). Authorize them with
  `read_authorizations` or `--authorize-unverified-reads`.
- A target with an action in an earlier path segment, which was a warning
  (`target_path_prefix`), is now refused; authorize the exact path with
  `--allow-action-target-path <target path>`.
- Some results that were SECURE are now INCONCLUSIVE, because the denial they
  rested on does not show an authorization decision (see Security): collection
  BOLA, BFLA, the RBAC role probes and the Visitor's BOPLA field rules when the
  Visitor's or the role's request was answered with 401, or with the denial
  Anonymous received (apart from per-request tracing members such as
  `request_id` or `timestamp`), and no Visitor own-resource baseline in the same batch shows
  that its credential was accepted; object BOLA, BFLA on an object operation
  and the Visitor's field rules there when the Visitor's cross-resource request
  was answered with 401, whatever its own-resource baseline shows; and BROKEN_AUTH and the Anonymous BOPLA
  field rules where the Owner sends an authorized shared gateway header that
  Anonymous does not. Compared with an earlier report, these checks are no
  longer conclusive.
- New JSON fields, all additive: the top-level `read_authorization` of the
  dry-run plan and of the scan's `--export-json` report (always present there)
  and `target_path_authorization` (only when a target path was authorized), and
  each plan operation's `risk_class` and, when allowed, `authorization_source`.
  A BROKEN_AUTH or BOPLA record whose Anonymous request lacked an authorized
  shared gateway header carries
  `decision_evidence.anonymous_without_shared_gateway_header: true`, and a
  record whose Visitor or role credential was not shown accepted carries
  `subject_denied_with_401` or `subject_denial_same_as_anonymous`.
  The `granttrace demo` report is unchanged. `report_schema_version` is
  unchanged; consumers that ignore unknown keys need no change.
- Without `GRANTTRACE_COMPARISON_KEY`, the demo produces the same console,
  HTML, JSON and SARIF output and exit codes as 2.7.1. Scans differ only as
  described above and under Security: refused reads, results that are now
  INCONCLUSIVE, the `read_authorization` record and the new console lines. `--help` gains lines for `granttrace diff`,
  `--authorize-unverified-reads` and `--allow-action-target-path`.
- With the key set, JSON reports gain the top-level `comparison_context`;
  `report_schema_version` stays 2, so a consumer that rejects unknown keys
  must accept it. A key shorter than 32 characters or with fewer than 8
  distinct characters stops a scan or the demo with exit code 2 before any
  request, without echoing the key; `--dry-run` does not read it.
- `granttrace diff` is new: exit code 0 when the comparison is done and 2 for
  invalid input; with a `--fail-on-*` option 0, 1, 2 or 3. Exit code 3 is new
  and only the gate returns it. The comparison JSON has
  `comparison_schema_version` 1.
- Reports from 2.7.1 and earlier have no fingerprints. They can be compared,
  but their findings are not comparable unless the missing parts are stated
  with `--assume-*` options, and the gate does not pass on them without
  `--gate-allow-assumptions`.

### Added

- `granttrace diff BASELINE.json CURRENT.json [--export-json PATH]
  [--assume-same-target] [--assume-same-identities]
  [--assume-same-configuration]` compares two JSON scan reports offline.
  Confirmed findings are matched by a stable finding ID (check, operation
  template and, for BOPLA, RBAC and mass assignment, the field or role) and
  classified as new, persisting, resolved or not comparable (#96).
  - A finding is resolved only when the same check on the same subject is now
    SECURE, PUBLIC or AUTHORIZED; SKIPPED, INCONCLUSIVE, ERROR, SUSPICIOUS or
    missing results are never treated as fixed. A finding is new only when the
    baseline verified the same check as not vulnerable; a first detection is
    not comparable and counted separately. A verdict only counts when its
    record shows a request (`requests_attempted` of at least 1, the rule the
    scanner applies to conclusive coverage); reports from 2.5.2 and earlier,
    which do not record request counts, are exempt.
  - No conclusion is drawn unless both reports are shown to cover the same
    target (the port included), the same test identities and, for the
    operation, the same specification, policy and resources.
    `--assume-same-target`, `--assume-same-identities` and
    `--assume-same-configuration` each state one missing part explicitly,
    never override a detected change, and are recorded on the comparison and
    on every finding that relies on them.
  - The output holds identifiers, verdicts and reason codes only, as ASCII:
    no evidence, response data or free text from the reports.
- With `GRANTTRACE_COMPARISON_KEY` set (at least 32 random characters), scan
  and demo JSON reports include `comparison_context`: keyed fingerprints
  (HMAC-SHA256 under a PBKDF2-derived key) of the target, the test identities,
  all credentials together, and each operation's specification, policy and
  resource values, so that `diff` can verify that two scans used the same
  configuration (#96).
- An optional security gate for CI on `granttrace diff`: `--fail-on-new`,
  `--fail-on-coverage-decrease` and `--fail-on-not-comparable` exit 1 for a
  regression shown by comparable reports and 3 when the gate cannot verify an
  enabled condition (#97).
  - The gate fails closed. It never passes on a blocked comparison, on a
    current report without any conclusive result, or on conclusions that rely
    on `--assume-*` statements unless `--gate-allow-assumptions` admits them;
    such a result is labelled as relying on assumptions. `--fail-on-new` also
    stays unverified for a confirmed finding not shown to be in the baseline,
    for a check verified safe in the baseline that is no longer conclusive,
    and for access newly accepted as PUBLIC or AUTHORIZED after the
    operation's specification, policy or resources changed.
  - `--github-actions` writes annotations and a Markdown step summary.
  - The comparison JSON gains a `gate` object when a `--fail-on-*` option is
    used. See `docs/ci-gate.md` (`docs/ci-gate.zh-CN.md`) and the example
    workflow in `examples/github-actions/`.

### Changed

- When UNKNOWN reads are refused, the console now says how to send them:
  `read_authorizations`, or `--authorize-unverified-reads` for GET and HEAD,
  neither of which releases a write signal. When no documented GET or HEAD
  operation is allowed, the console warns that the scan tests none of them.
  In that case the `--init-config` checklist adds
  `read_authorization_review.no_read_evidence`. Both name the usual causes:
  no operationId, or one generated from the HTTP method, such as
  drf-spectacular's `<resource>_list` and `<resource>_retrieve`. Read
  classification is unchanged.
- `docs/read-only-request-policy.md` documents operationIds generated from
  the HTTP method (Django REST framework, NetBox), and lists one known limit:
  a generated read-verb prefix (drf-spectacular's
  `OPERATION_ID_METHOD_POSITION = "PRE"`) still counts as read evidence.

### Fixed

- A verb that ends, pauses, extends or takes over a session, followed by
  `session` or `sessions`, is now read as an action, not as a noun compound.
  Examples: `logout`, "log out", `kill`, `expire`, `refresh`, `renew`, `lock`.
  Previously `GET /auth/logout-session` documented as `getLogoutSession` was
  READ and sent by default, and an operationId such as `log-out-session` or
  `logOutSession` was UNKNOWN, so `--authorize-unverified-reads` released it.
  Both are WRITE now. `checkout-sessions` and `login-sessions` are still
  read. The classification of the real-specification snapshot is unchanged.
- Session cookie authentication works from the specification to the wire. An
  `apiKey` `in: cookie` scheme that a security requirement uses is drafted by
  `--init-config` for owner and visitor under `identities.*.parameters`;
  configuration validation and the Python API accept such a session cookie as
  the identity's authentication; and it is sent with every request of that
  identity, roles included, whether or not the operation declares the cookie.
  Previously the drafted cookie-only configuration failed validation ("no
  effective authentication material"), and an RBAC role probe on an operation
  that declares an authentication cookie failed with `KeyError`.
- Two operationId namespaces are now read before the method part.
  - FastAPI's recommended `{tag}-{route name}` operationIds for client
    generation (`items-read_items`, `users-read_user_me`). Every GET named this
    way was UNKNOWN, so a scan of such an API (full-stack-fastapi-template, for
    example) sent none of its reads by default.
  - Lowercase `__` namespaces (`users__get_user`).

  Write signals still refuse, and kebab-case names (`get-user`) are read whole.
  The real-specification snapshot is unchanged.

### Security

- Every documented GET and HEAD operation, and every POST declared
  `read_only: true`, is classified WRITE, READ or UNKNOWN. READ needs
  positive read evidence without a write veto: the operationId's method part
  (read after `/`, `\`, `::`, `.`, `#`, or a leading uppercase-containing
  `Controller_` / `Resource_` prefix such as `repos/get`, `Svc.getX`,
  `Ctrl_GetX`, `VirtualMachines_Get` and `UsersController_findOne`, while keeping
  snake_case methods with uppercase suffixes such as `get_order_byID` and
  `fetch_Order` intact, and stripping FastAPI-style lowercase HTTP method
  suffixes on all-lowercase snake_case identifiers such as `...__get` so an
  HTTP method suffix never supplies read evidence) leads with a read verb, or
  pairs an action homograph with an object it reads (`resolveHostname`), and any
  summary does not match an existing write or side-effect rule (noun phrases
  such as `"User details"` or summaries starting with `"Returns ..."` /
  `"Download ..."` do not contradict a read operationId). A summary alone is
  never evidence, including for homograph metadata clearances. An UNKNOWN
  operation (no operationId, or one such as `completeCart`, `payrent` or
  `nudge_user_users__user_id__get`) is
  refused by default (`safety_signal: unverified_read`). A GET or HEAD is sent
  only when it routes to a documented operation the policy allows (a HEAD may
  route to a documented GET, and when both GET and HEAD are documented on the
  same path either refusal blocks both methods); a read that routes to no
  documented operation is
  refused (`undocumented_read`), except a configured write readback, which gets
  its own decision. The read decision is also a gate a subclass cannot
  override, given to the transport as `read_guard`.
- The operator can authorize reads: `read_authorizations` lists exact
  operation keys, and `--authorize-unverified-reads` (Python API:
  `authorize_unverified_reads=True`) authorizes every UNKNOWN GET and HEAD.
  An authorization releases an UNKNOWN operation or one refused only by its
  specification metadata; it never releases a path vocabulary action, a filled
  value, a query or body write switch, a method override or a write method.
  `--validate-config` honours `read_authorizations` before warning about
  metadata-only or homograph refusals, and `--init-config` lists the operations
  to review in `read_authorization_review`.
- The plan and the JSON report give every read operation its `risk_class` and
  `authorization_source` (`policy:read_evidence`,
  `specification_metadata_clearance`, `operator_authorization`,
  `operator_blanket`) in a new top-level `read_authorization` record, which
  itemizes every operation sent without the policy's own read evidence with the
  requests attempted for it (including HEAD requests sent through a GET-only
  route); the console and the HTML report list them too.
  Specification metadata is described as untrusted evidence.
- A documented path template no longer certifies the values filled into it.
  `GET /reports/{kind}` with `kind` filled from an enum, example, default,
  `parameter_values` or identity configuration as `delete` was sent, while the
  literal path `/reports/delete` was refused. Every concrete GET, HEAD and
  read-only POST path is now checked with the literal-path rules, and the
  template's metadata check applies on top; either refusal wins. Some
  legitimate values that read as actions (`transfers`, `imports`, `updates`)
  are now refused as their literal paths already were; use `parameter_values`
  to select another value.
- An HTTP method must be exactly one RFC 9110 token. `"GET "`, `" GET"`, an
  empty or non-ASCII method is refused before any connection, and a valid
  method is checked and sent in one upper-case spelling (a direct Python API
  call with `"get"` now sends `GET`).
- `HttpTransport` always applies its base request policy below its fixed
  `base_url`; a `request_guard` can only add refusals, and a malformed guard
  decision or an exception refuses. A guard decision whose own lookups raise
  refuses instead of raising from `read_policy_refusal()`.
- Every transport rule now reads the request urllib sends: the unwrapped URL,
  the headers it keeps and the JSON body decoded from its bytes. A tuple in a
  read-only POST body is checked as the array it is sent as; a body JSON
  cannot carry is refused.
- A path piece in another letter case or in a form a case-insensitive router
  treats as equal (`wItHdRaW`, `wıthdraw`, `WİTHDRAW`, full width) is refused
  like the action it routes to. A word written in one case (`deleteall`,
  `DELETEALL`, `createreport`, `getorcreate`) gets the decision of its
  camelCase spelling when it starts with an action verb of five or more
  letters; inflections and derivations (`deleted`, `publishers`,
  `cancellations`) stay single words, and a lower-to-upper case change the
  writer made (`ReSettlement`, `deletedItems`) is respected. This applies to
  path pieces and filled values, operationIds and body or query action values.
- A `name=value` pair in a path (matrix `;action=delete`, an exploded object)
  gets the same write-switch rules as the query string.
- A `_method` or `X-HTTP-Method-Override` value in a query string or body is
  refused for every state-changing method in the IANA registry and PURGE, not
  only PUT, PATCH and DELETE.
- A summary with a manner adverb before a write verb ("Permanently deletes the
  job", "Permanently deletes jobs older than 30 days") is recognised as naming a
  write; passive-voice side-effect descriptions ("The job is permanently
  deleted") are not.
- A policy refusal is structured: `HTTPResult.refusal` names the reason, the
  signal and the policy layer (`auditor`, `transport_request`,
  `transport_base`, `transport_guard`). Every report record decided on a
  refused request carries `safety_refusals`, `policy_layer`, `safety_signal`
  and, for the built-in detectors, `refused_observations`, and never
  concludes SECURE, PUBLIC or AUTHORIZED. This holds for each record that
  shares one batch of Owner, Visitor and Anonymous observations (BOLA,
  BROKEN_AUTH, BFLA, BOPLA, BOPLA_EXPOSURE and the RBAC records), not only the
  first; a record of that batch whose decision does not use the refused
  observation keeps its verdict and is marked `shared_observation_refused`.
  A 401 for an expired or rejected credential is a response, not a refusal;
  the entry on rejected credentials below describes how it is decided.
- GET and HEAD read the base form of every word of the declared read-only
  POST vocabulary as an action, so the two methods share one vocabulary and
  differ only where POST is stricter (it also refuses the plural, third-person
  and -ing forms in identifiers). This covers payments and their reversals
  (`charge`, `payout`, `refund`, `redeem`, `renew`), clearing data (`purge`, `clear`, `drop`, `destroy`,
  `truncate`, `flush`, `wipe`), sessions and subscriptions (`logout`, `log-in`,
  `sign-up`, `subscribe`, `unsubscribe`, `follow`), confirmation links
  (`confirm`, `verify`, `resend`, `retry`), the rest of the POST vocabulary
  (`add`, `register`, `sync`, `refresh`, `toggle`, `increment`, `grant`,
  `invite`, `checkout`, `merge`, `upsert` and others) and lifecycle actions
  (`archive`, `block`, `endsession`, `pause`, `suspend`, `deploy`, `rollback`,
  `roll-back`, `tear-down`, `opt-out`, `capture`, `void`, `dismiss`,
  `acknowledge`, `vote`, `join`, `release`, `lock`, `claim`, `settle`,
  `replay`, `reindex`, `regenerate`, `evict`, `erase`, `expire`, `freeze`,
  `migrate`, `escalate`, `drain`, `exec`, `broadcast`, `upvote`, `copy`, `fork`,
  `mark-as-read` and others). A documented `GET /payments/{id}/refund`,
  `GET /cache/purge` or `GET /docs/{id}/archive`, or a safe template filled with
  such a value, is no longer sent. Plurals and -ing forms are collections and
  states (`/refunds`, `/runs`, `/jobs/running`, `/archives`). The vocabulary is
  still heuristic: see the known limits for what it does not recognise.
- For GET and HEAD a following noun can make a noun compound, depending on the
  word: a metadata noun (`refund-status`, `sync-status`, `merge_requests`,
  `logout-url`, `/v1/checkout/sessions`, "Retry policy") after any word but a
  clearing verb; a record noun (`run-history`, `login-history`, `ban-list`,
  `change-log`) only after a word that is also a common noun and does not take
  records as its object. After `clear`, `purge`, `flush`, `wipe`, `truncate`,
  `destroy`, `drop` and `rotate` no noun does: "Clear state", "Clear history",
  `purge-logs` and `rotate-logs` are refused.
- An action after a noun in a two- or three-word piece (`session-logout`,
  `cache-purge`, `jobs_run`) and the method part of a namespaced operationId
  (`AuthController_logOut`, `Payments_Refund`, `BillingService.refundPayment`)
  are refused; `dry-run`, `last-update`, `getLogoutUrl` stay reads. A read
  action does not make a compound with any vocabulary word read-only
  (`getOrRedeemVoucher`, `findAndArchive`).
- In query strings and request bodies, a namespaced run (`jobs:run`,
  `force_run`) and a two-word action (`user.log_out`, `node.shut_down`) name a
  write; dry-run spellings (`dry-run`, `test_run`) do not. A query string that
  overrides the method to POST (`?_method=POST`) is refused like the
  `X-HTTP-Method-Override` header. A GraphQL `operationName` is read as a label
  only when the request's document has no mutation and has a query or
  subscription operation of that name (`GetRefund` in
  `query GetRefund { ... }`); without a document (a persisted query) it is
  still read as an action.
- Single-case words: `deleteship` and `updateage` are a verb and its object;
  `clearinghouse` and `importantnotes` get their camelCase reading. Look-alike
  letters of other scripts are folded for GET and HEAD (`r\u0435fund` with a
  Cyrillic e is refused).
- Third-person forms of verbs that end in a consonant and "y" ("Modifies the
  record", "Verifies the token") are recognised; they were spelt "modifys".
- A declared read-only POST keeps every identifier rule of 2.7.1: every form
  of the POST vocabulary is refused in an operationId (`refundsAndSearch`) and
  in a path piece (`/confirms/search`). The one relaxation is a whole path
  piece that names a collection: `refunds`, `bans`, `unlocks`, `kills`,
  `declines` and `drops` (`POST /refunds/search`). `retries`, which 2.7.1 did
  not recognise as a form of `retry`, is read as a collection as before.
- A declared read-only POST is sent only when the path as sent and the path
  once decoded are each owned only by declared, safe operations (the matching
  templates with the fewest parameters); an encoded slash or backslash in a
  POST path is refused by the transport (`path_ambiguity`).
- A GET or HEAD request never carries a body. `HttpTransport` refuses a GET
  or HEAD body (`{"_method": "DELETE"}`, a GraphQL mutation, any JSON value)
  or a `Transfer-Encoding` or non-zero `Content-Length` header before any
  connection (`policy_layer: transport_request`, `safety_signal:
  request_body`); the auditor refuses it first (`policy_layer: auditor`).
- `HttpTransport` sends GET, HEAD and POST under the read-only rules and
  refuses every other method (PATCH, PUT, DELETE, OPTIONS, TRACE, WebDAV and
  extension methods) unless `send()` receives a `WriteAuthorization` for
  exactly that method and URL (`safety_signal: write_authorization`). An
  authorization is used by the first request it lets through, cannot name GET,
  HEAD or POST, cannot be copied or pickled, and relaxes no other rule; a write
  whose query or body overrides its method (`?_method=DELETE`) is refused
  (`safety_signal: method_override`).
- The Python API keeps the CLI's boundary. `APISentinelAuditor._http_request`
  sends a PATCH or PUT only with write tests enabled, to a URL below the target
  that routes only to allowlisted operations of that method, with independent
  state authority, and then with a fresh `WriteAuthorization`; any other
  method is refused. It sends a POST only to an operation declared
  `read_only: true` whose metadata passes the read-only checks
  (`safety_signal: post_read_only_declaration`).
- `build_plan()` and `--dry-run` refuse what the scan refuses: a declared
  read-only POST whose body asks for a write is `safety_blocked`, and a HEAD
  operation (never sent) shows the policy decision. `--validate-config` warns
  about every configured read operation, and every filled value, that the
  read-only policy refuses.
- A target whose path names an action in any segment
  (`http://host/admin/impersonate`, `http://host/x/delete-all/api/v1`) is
  refused before any request, and the transport refuses such a `base_url`.
  `--allow-action-target-path <target path>` (Python API:
  `allow_action_target_path="<target path>"`) authorizes exactly that path; the
  flag without a value authorizes the configured target. The plan and the JSON
  report record the authorization as `target_path_authorization`, and every
  request below the target is still checked. A segment ending in a service
  word (`/upload-gateway/api`) is a service name, and a bare action homograph
  segment (a `test` stage) is reported as a warning.
- Words outside the vocabulary that are also common read nouns (`close`,
  `open`, `resume`, `resolve`, `complete`, `reverse`, `end`, `leave`, `test`, `fire`,
  `scale`, `star`, `post`) are read by what they act on. With an object they
  act on they are an action in any path piece, identifier or prose clause
  (`close-ticket`, `chat.postMessage`, `closeTicket`, `closeaccount`, "Resolve
  an incident", "Permanently closes the account"). Alone in a path's last
  segment or the one before it they are an action (`GET /accounts/{id}/close`,
  `/subscriptions/{id}/resume`, `/tickets/close/{id}`), unless the operation's
  operationId or summary leads with a read and names the word
  (`readAppsV1NamespacedDeploymentScale`, "Check if a gist is starred",
  `getCandidateResume`) or names an object the word reads (`resolveHostname`).
  Such reads without that metadata are now SKIPPED (`safety_policy`), for
  example `GET /gists/{id}/star`, `GET /dns/resolve` and Slack `auth.test`;
  plurals and noun compounds (`/posts/{id}`, `closePrice`, `test-results`,
  `leave-requests`) stay reads.
- A singular noun-homograph resource name followed by an identifier
  (`/refund/{id}`, `/run/{id}`, `/checkout/{id}`) is read when the operationId
  or summary leads with a read and names it (`getRefund`), and refused
  otherwise. Metadata never clears a vocabulary action
  (`/payments/{id}/refund` stays refused whatever its summary says), a
  synthesized operationId is no evidence, and a declared read-only POST is
  never cleared.
- A concrete path gets the documented template's decision and nothing more:
  it keeps a cleared literal only when it routes to that template with the
  same literal in the same segment (`concrete_path_risk(...,
  read_clearances=...)`, `HttpTransport(read_clearances=...)`). A value filled
  into a template is never cleared, and a transport built without the
  specification refuses every such path.
- A single-case word that is a short vocabulary verb followed by an object
  from a closed list is refused (`payinvoice`, `runjob`, `dropall`,
  `stopall`, `initdb`); `payload`, `runtime`, `address`, `stopwatch`,
  `runbook` and `lockfile` stay reads. In a piece of three or more words an
  action after `bulk`, `mass`, `batch`, `do` or `force`, or before such an
  object, is refused (`bulk-delete-users`, `do-refund-now`), unless a read,
  test, timing or version word comes first or a metadata noun ends the piece
  (`get-user-logout-url`, `user-delete-requests`).
- Write prose that was not recognised is refused: a manner adverb before a
  verb with a bare object ("Permanently deletes jobs older than 30 days"), a
  clearing verb in the third person ("Purges cached entries"), a modifier
  before an action ("Force logout of all users"), a destructive noun before
  "of" ("Deletion of stale sessions"), a one-word imperative summary
  ("Logout", "Shutdown") and a short noun-then-action summary ("Session
  logout"). "Deletion status of a job", "Bulk delete status", "Job run" and
  one-word noun titles ("Run", "Refund", "Ban") stay reads.
- A path that NFKC normalization or a separator look-alike would route
  differently is refused as `path_ambiguity` (fullwidth dots and slashes, the
  two-dot leader, the division and fraction slashes), and so is a query string
  whose NFKC form asks for a write (`upsert＝true`).
- A target path segment that is a bare action homograph (such as a stage named
  `test`) is reported as a warning by `--validate-config`, `--dry-run` (the
  plan's `target_warnings`) and the scan rather than refused, whereas segments
  that name a vocabulary action are refused unless authorized with
  `--allow-action-target-path`.
- A POST is sent only to an operation declared `read_only: true` even when a
  subclass overrides `_request_risk`, `_transport_request_risk` or
  `_post_declaration_risk`: the auditor checks the declaration in its own
  request path and gives the transport a fixed `post_guard`, which also
  refuses a subclass that calls `_send_http_request` directly. A custom
  auditor that relied on such an override to send an undeclared POST is
  refused now.
- Known limits of the read-only policy are listed in
  `docs/read-only-request-policy.md`.
- A read action no longer clears an operation whose name writes when the
  resource is missing. Compounds such as getOrCreateCart, findOrCreateUser,
  fetchOrGenerateKey, getOrInitializeSession, findOrInsertRow, getAndSet,
  getOrPut, getOrRefreshToken, getOrRotateKey, searchAndArchive,
  getNextAndDequeue, fetchMessagesAndAck, getOrAutoCreate, compareAndSet,
  computeIfAbsent and createTableIfNotExists are refused before any
  request, in camelCase, snake_case, kebab-case and dotted operationIds, in
  path segments and in concrete path values, for GET and HEAD as well as for
  declared read-only POSTs. A summary or description such as "Get or create a
  cart", "Returns the cart, or creates one if none exists" or "If the cart does
  not exist, a new one is created" is refused too. Previously these were sent
  because only a leading verb or a verb after "and", "then" or "also" was
  recognized. Names such as getOrDefault, findOrFail, searchByNameOrEmail and
  searchOrders, and "View or export a report", are unaffected.
- A declared read-only POST whose own body asks for a write (a GraphQL
  mutation, also written with commas or comments, an `action`, `op`, `mode` or
  `operationName` naming a write, also namespaced as in `cart.create`, a
  `_method` or `X-HTTP-Method-Override` of PUT, PATCH or DELETE, a true
  `upsert`, `createIfMissing`, `auto_create` or `save_search`-style flag, or a
  dry-run switch turned off, also inside JSON sent as a string) now fails
  configuration validation; nothing is sent. Data fields named after a verb
  (`create_by`, `update_time`, `delete_flag`) are not write flags. The message
  names the kind of request, never a body key or value.
- The query string of every request is checked before it is sent: the same
  write switches (`?upsert=true`, `?create=1`, `?_method=DELETE`,
  `?dry_run=false`), whether they come from a specification default, a
  generated required value or `parameter_values`, refuse the request with
  signal `query`, for GET as well as for read-only POST. Ordinary query data
  such as `?page=2`, `?include_deleted=true` and `?store=1` is unaffected.
- Configuration validation refuses an identity or role header that overrides
  the HTTP method (`X-HTTP-Method-Override`, `X-HTTP-Method`,
  `X-Method-Override`) to anything but GET or HEAD: these headers are sent with
  every request, so they would turn reads into writes. Role bodies, which
  replace the Owner body on read-only POST role probes, get the same body check
  as `body` and `identity_bodies`.
- These rules no longer depend on the CLI. An `APISentinelAuditor` built
  directly from Python refuses such identity headers and role bodies when it
  is constructed (`ValueError`), and the HTTP transport refuses, before any
  connection, every request with such a header, every GET, HEAD or POST whose
  query string asks for a write and every POST with a body that asks for a
  write, so identities changed after construction are covered too.
  A refused request is recorded as `ERROR` with "no request was sent" and is
  not counted as attempted. Previously a program that skipped configuration
  validation sent `X-HTTP-Method-Override: DELETE` on every GET and a role's
  GraphQL mutation on the read-only POST role probe.
- Identifiers are normalized (NFKC), stripped of invisible format characters
  and combining marks (a zero-width space inside "Create" no longer hides the
  word) and split after acronyms (getORCreate) before the check. A declared
  read-only POST whose operationId or path mixes
  ASCII and non-ASCII letters in one word is refused (`identifier_script`),
  because a look-alike letter would hide the action word.
- Declared read-only POSTs also refuse operationIds and path segments that
  start with ensure, provision, spawn, init, initialize, instantiate, allocate
  or persist, or with the abbreviations del, rm, upd, mk and crt, and summaries
  or descriptions that start with one of the full verbs (for example
  "Initializes the session"). A POST path segment named `init` is therefore
  refused as well. Abbreviations are not applied to concrete path values, so an
  id such as `rm-101` is still sent.
- Owner and visitor, or two roles, that send the same value for an
  authentication cookie, Authorization or an `auth_header_names` header are
  refused, also when a second cookie or a different bearer token makes the
  rest of their credentials differ. Previously `SESSIONID=<same>; theme=dark`
  and `SESSIONID=<same>; theme=light` passed validation and every visitor
  request authenticated as the owner, so BOLA was confirmed falsely.
- Roles are held to the identity rules: each role needs its own credentials,
  different from every other role's. A credential that every alternative of
  every security requirement includes (Authorization, an `apiKey` header or
  session cookie) is sent by every authenticated identity or by none, and so
  is a header listed in `auth_header_names`; where the specification offers
  alternatives (`[{bearerAuth: []}, {sessionAuth: []}]`), identities may
  authenticate differently. Previously a role without credentials, or without
  the credential the API requires, was probed unauthenticated and its 401
  recorded as a SECURE denial, and a role reusing the privileged role's
  credentials was confirmed as an RBAC violation.
- A cookie that is no credential (a theme, a language) no longer
  authenticates an identity: only the session cookies the specification
  declares count, or, without one, cookies named like a credential. An owner,
  visitor or role with only such cookies was accepted and sent unauthenticated
  requests, and a visitor or role refused that way was recorded as a SECURE
  BFLA or RBAC denial. Anonymous may not have a Cookie header of its own.
- Anonymous may not carry a session cookie or a declared credential in
  `identities.anonymous.parameters` or `parameter_values.*.anonymous`, and a
  session cookie may not be a `common` or operation-wide value.
- These identity rules are applied by configuration validation, by
  `APISentinelAuditor` construction and again before each request, so an
  identity changed after construction sends nothing (`INCONCLUSIVE` or
  `ERROR`, "no request was sent"). Messages name identities, headers and
  cookies, never values.
- Two identities may no longer share the value of any header that can identify
  the caller: Authorization, a declared `apiKey` header, an `auth_header_names`
  header, or a header named like a key, token, secret, session, sid, user,
  credential or signature (`X-API-Key`, `X-Gateway-Token`,
  `Ocp-Apim-Subscription-Key`, `X-SessionKey`, `X-User-Id`), nor a
  session-like cookie (`JSESSIONID`, `PHPSESSID`), also when the specification
  declares other cookies. Previously a shared `X-API-Key` behind different
  Bearer tokens passed validation, and a server that identifies callers by the
  key treated the visitor as the owner.
- An application-level gateway header that every test account really shares
  can be authorized explicitly in `identity_isolation.shared_gateway_headers`.
  It is accepted only where the specification, resolved operation by
  operation as the scanner resolves it (path-item `$ref` included), requires a
  per-identity credential next to it wherever it applies; an operation where
  shared credentials alone authenticate (`[{ApiKeyAuth: []}]`, also
  `[{ApiKeyAuth: []}, {}]`), a scheme GrantTrace cannot send in the same
  alternative, or any security declaration or operation that does not
  resolve refuses it. Authorization, Cookie and session-like headers can never
  be listed. The specification proves only what it declares, so the console,
  the JSON report, the dry-run plan and the HTML report mark such a scan with
  `"backend_identity_binding": "unverified"` under `identity_isolation`.
- With an authorized shared gateway header, an Anonymous request that does not
  send it, or sends another value, can be rejected by the gateway for the
  missing header before the application checks authentication. On an operation
  where the Owner sends the header, BROKEN_AUTH and the Anonymous BOPLA field
  rules are therefore INCONCLUSIVE instead of SECURE
  (`decision_evidence.anonymous_without_shared_gateway_header`), and the report
  notices say so instead of stating that SECURE cannot occur. A backend that
  identifies every holder of the key as the Owner was reported with SECURE
  authentication; 2.7.1, which accepted such a shared key without any opt-in,
  reports it the same way.
- A denial of the Visitor's or a role's request concludes SECURE only when it
  shows an authorization decision. Without a valid Visitor own-resource
  baseline in the same batch (collection BOLA, BFLA, the RBAC role probes and
  the Visitor's BOPLA field rules), a request answered with 401 Unauthorized,
  whose credential the server did not accept, or with the denial Anonymous
  received, is INCONCLUSIVE (`reason_category: missing_baseline`;
  `decision_evidence.subject_denied_with_401` or
  `subject_denial_same_as_anonymous`), and Visitor BOPLA without `visitor_self`
  requires a complete, decidable Anonymous control observation. Previously, and in 2.7.1, an expired,
  revoked or ignored Visitor or role credential made these checks SECURE. A
  denial is the one Anonymous received when it has the same status and body,
  or, for a clean JSON denial (HTTP 401/403/404 as well as HTTP 200
  application-level `AUTH_DENIED` envelopes) or RFC 9457 problem body, when the bodies differ
  only in the per-request tracing members a clean denial may carry
  (`timestamp`, `request_id`, `trace_id` and their spellings, including empty or null values), which
  frameworks and gateways add to every response. An
  API that gives Anonymous and a forbidden identity the same denial now gets
  INCONCLUSIVE there. A valid Visitor own-resource baseline (object BOLA, BFLA
  on an object operation and the Visitor's field rules there) still excuses the
  denial Anonymous received, but a Visitor request answered with 401 is
  INCONCLUSIVE whatever its own-resource baseline shows: the auditor sends the
  cross-resource request before that baseline, and the baseline does not show
  that the credential was accepted for it (an own-resource endpoint that checks
  no credential, a token not yet valid when the cross-resource request was
  sent). 2.7.1 reported these checks SECURE, also for an API that answers
  another user's object with 401 instead of 403 or 404.
- `charge` and `payout` are payment actions like `refund`: the base form in a
  GET or HEAD path piece or identifier (`GET /payments/{id}/charge`,
  `chargeCard`, `payoutAccount`) and an imperative or third-person summary
  ("Charge the payment method", "Charges the card on file") are refused, also
  under `--authorize-unverified-reads`; plurals and noun compounds
  (`/v1/charges`, `/v1/payouts/{payout}`, `charge-status`) stay reads, and a
  declared read-only POST such as `POST /charges/search` stays allowed. `open` is an action homograph like `close`: in identifiers and paths it acts on a single
  object (`openTicket`, `/tickets/{id}/open`) and reads as an adjective with a plural
  (`openTrades`, `openOrders`), while in prose it acts on both singular and plural
  objects in verb position ("Open the ticket", "Opens all tickets", "Opens tickets",
  "Open all tickets"), keeping bare plural noun phrases ("Open tickets for the account")
  and read nouns (`open-price`, `opening-hours`, `/openapi.json`) as reads. Previously
  these GET operations were sent; 2.7.1 sends them too. A path that ends in
  `open` without read evidence naming it (`GET /reports/open`) is now SKIPPED.
  The value of a query or read-only POST body action switch (`action`, `op`,
  `command`, `mode`...) that pairs an action homograph with an object it acts
  on (`?action=openTicket`, `?action=v1.openTicket`, `?action=tickets.openticket`,
  `?action=closeTicket`, `{"action":
  "openAccount"}`) is refused as a write, as `?action=charge` is; a state
  filter such as `?mode=open` or `?status=closed` is still sent. 2.7.1 sent
  these requests.
- Terminal output of `granttrace diff` escapes the markers a CI runner reads
  as workflow commands in every mode: the bracket of `##[` is printed as
  `\u005b` and the first colon of a leading `::` as `\u003a`. A role or
  field name in a report therefore cannot set a step output, add an
  annotation, mask log text or stop command processing in GitHub Actions.
  Only text containing these markers looks different; the JSON keeps the
  values exactly. Found and fixed before release (#97); no released version
  contains `diff`.
- `--github-actions` additionally prints report text between
  `::stop-commands::` and a random token, escapes annotation data and
  entity-encodes report text in the step summary.
- Comparison keys are stretched with PBKDF2 (200,000 iterations) before
  HMAC-SHA256. Credentials are never written to a report or fingerprinted one
  by one: identity fingerprints mask them, and all credentials together enter
  one combined fingerprint.

### Known limitations

- Reports are not signed. Anyone who can edit a report can change verdicts or
  copy another report's `comparison_context`; a forged baseline that lists a
  vulnerability as confirmed makes it persisting, and `--fail-on-new` lets
  persisting findings through. Use a baseline the change under test cannot
  influence.
- Changes to test data on the server between the scans are not visible:
  resolved means no longer reproduced with this configuration.
- A comparison key someone can guess can be found offline; use a random key.
  Scan options such as read-only mode, timeouts or the response-size limit
  are not fingerprinted.
- Without the key, every conclusion rests on `--assume-*` statements that the
  reports cannot check.
- A passing gate does not show that the API is secure. In CI, code from a
  pull request runs on the same runner as the gate; `docs/ci-gate.md`
  describes the setup the gate relies on.
- The terminal escaping covers the GitHub Actions command syntax; other CI
  systems' log commands, such as Azure Pipelines `##vso[`, are not escaped.

## 2.7.1 - 2026-11-11

A maintenance release. Detectors, evidence standards and report formats are
unchanged from 2.7.0.

### Changed

- A real scan of a target other than a loopback address (`localhost`,
  `127.0.0.0/8`, `::1`) now needs identities from `--config`. Without them the
  CLI exits with code 2 before sending any request and lists the
  `--init-config`, `--validate-config` and `--dry-run` steps. It used to fall
  back to the built-in mock identities, placeholder credentials and resource
  IDs meant only for the bundled mock server, and scan the target with them.
  Look-alike hosts such as `localhost.example.com`, `127.0.0.1.nip.io` or
  integer IPv4 spellings count as remote. A loopback scan without identities
  still runs, with a warning that the mock identities are in use; a dry run
  without identities stays offline and points to `--init-config` instead of a
  scan command. `granttrace demo`, `--init-config`, `--validate-config` and
  scans with configured identities are unchanged (#92).
- The console shows the scan target before a scan (`Scan target: ...`),
  sanitized like the report's target (#92).
- `--help` describes GrantTrace as read-only authorization auditing, states
  the default target, and says that active PATCH/PUT checks run only in the
  built-in demo and stop before any write against `--target` (#92).

### Documentation

- The README no longer says GrantTrace "never writes to your API": it sends
  GET requests and query-style POSTs you declare read-only, never PATCH, PUT
  or DELETE, and a declared read-only POST is not proven free of side effects.
  The demo's findings are described as planted test flaws, and the sample
  report link explains that GitHub shows HTML source. The report screenshot is
  retaken from the 2.7.0 demo (#92).
- `SECURITY.md` and the command-line reference describe the new requirement
  for a non-loopback target (#92).

## 2.7.0 - 2026-11-11

### Added

- BOLA on query-style POST operations. A POST is sent only when its `bola`
  policy declares `read_only: true` and gives the request body; its path,
  operationId or summary must name a read action (search, query, lookup...)
  and none of its metadata or concrete path may name a mutation. `body` is
  sent unchanged by every identity; `identity_bodies` gives the Owner body
  (repeated by the Visitor's cross request and Anonymous) and an optional
  `visitor_self` body. Anything else is skipped or inconclusive with zero
  requests, and a rate-limited POST is never retried.
- Sensitive-field leads (`detect_sensitive_exposure`, OWASP API3): unmasked
  sensitive-named Owner values that reach the Visitor at the same JSON path.
  `CONFIRMED` only with an explicit `deny` policy, a confirmed object-level
  decision on the same observations and a value that differs from the
  Visitor's own record; otherwise `SUSPICIOUS`. Values are never reported,
  and the analysis is bounded on untrusted responses.
- Role matrix (`identities.roles`): for operations with a `required_role`,
  one request per configured role, decided with the BFLA evidence standard
  (valid privileged baseline, clean Anonymous denial, configured protected
  data in the role's valid response). Shown in the HTML report and the JSON
  `rbac_matrix`; confirmed violations are exported to SARIF as `GT-BFLA-001`,
  confirmed sensitive-field findings as `GT-BOPLA-001`.

### Changed

- The Windows portable build, its verifier, its workflow and the packaged
  README and launcher read the version from `pyproject.toml` and
  `core/__init__.py` (checked to agree) instead of repeating it. A test fails
  on any drift.

## 2.6.0 - 2026-11-09

### Added

- Read-only Broken Authentication (CWE-306, SARIF `GT-AUTH-001`) and Broken
  Function Level Authorization (CWE-285, `GT-BFLA-001`) checks, and private-data
  checks for collection endpoints (CWE-639). Confirmation requires explicitly
  configured `private_data_paths` and role policy; names and keywords alone stay
  leads (#43).
- PUT mass-assignment checks that use complete replacement snapshots and verified
  rollback. Like PATCH, they run only with independent authoritative resource
  state, which only internal test fixtures provide (the bundled demo tests
  PATCH); external CLI targets stay blocked before any write (#43).
- Evidence-bound read-only property authorization (BOPLA, CWE-200) driven by
  explicit per-operation `bopla` field rules and resource bindings (#44).
- GET header and cookie parameters, including header arrays and objects, sent
  from `parameter_values`; authentication headers and cookies stay
  identity-scoped and cookie arrays/objects are rejected under RFC 6265
  (#45, #46). Swagger 2 header values are validated before transport (#47).
- Opt-in remote `$ref` resolution over HTTPS (`--allow-remote-refs` with
  `--remote-ref-host`): exact host allowlist, SSRF and DNS-rebinding defences,
  no redirects, size/count/depth/time limits, and no fetching in offline modes.
  See [docs/remote-references.md](docs/remote-references.md) (#48).
- `--init-config` drafts the remaining inputs a scan needs, as placeholders
  that still block validation until replaced. Required GET business headers and
  cookies get one value per requesting identity (owner, visitor and anonymous)
  in `parameter_values`; required authentication headers go to owner's and
  visitor's `identities.*.headers`, and required authentication cookies to their
  `identities.*.parameters` (#74 stopped drafting optional authentication
  headers). PUT operations get parameter values and a readback
  draft like PATCH, with the extra PUT rules in the checklist. Optional
  parameters, ignored headers such as `Accept` and unsupported cookie forms
  are not drafted, and the checklist says why for each. A draft completed with
  real values now plans every drafted GET check, where previously its required
  headers and cookies were missing. The checklist no longer marks parameters of
  operations GrantTrace does not test, such as DELETE, as included in the
  draft (#73).
- A case study of a scan of VAmPI, a deliberately vulnerable API, in its
  vulnerable and secure modes: which of its vulnerabilities GrantTrace confirms,
  which it misses and why, and the request log of the read-only scan. Helper
  scripts in `examples/vampi/` reproduce it. See
  [docs/case-studies/vampi.md](docs/case-studies/vampi.md) (#81).
- `bola.<operation>.not_found_is_denial` reads a 404 as a denial, for APIs
  that hide other users' objects with "not found" instead of 403. A Visitor or
  Anonymous 404 counts only when the Owner received a valid response to the
  same request, the body is empty or only says the object was not found (a
  full-message grammar with at most one word naming the resource type, in a
  known error envelope or Problem Details), and none of the Owner's values
  appears in it; any other 404 keeps its default meaning, `INCONCLUSIVE`.
  BOLA, Broken Authentication, BFLA and collection checks of the operation
  apply it; BOPLA field rules do not. A 404 denial gives `SECURE` with
  confidence 0.95, below an explicit 401 or 403, and the evidence records the
  setting. Secure-mode VAmPI's book lookup now reports `SECURE` instead of
  `INCONCLUSIVE` (#82).
- The VAmPI case study confirms the debug endpoint's password exposure with a
  BOPLA field rule: the Owner's password in `/users/v1/_debug` may be read by
  the Owner only, although the specification leaves the endpoint open, so both
  the Visitor and Anonymous results are `CONFIRMED` (`GT-BOPLA-001`) in both
  modes. `examples/vampi/prepare_config.py --debug-field-rule` writes the rule;
  it runs as a separate scan because BOPLA's privacy boundary omits response
  details from the whole report. The configuration guide now points to field
  rules for private fields on operations without an authentication
  requirement (#83).
- A case study of a read-only scan of OWASP crAPI 1.1.6: GrantTrace confirms
  another user's mechanic report (challenge 2), the order lookup without
  authentication (challenge 14), an administrator user list any user can read,
  and, with BOPLA field rules, post authors' email addresses and vehicle IDs
  (challenge 4). Challenge 1 stays `SUSPICIOUS` because crAPI's identity service
  answers requests without a token with a Java `toString()` instead of JSON.
  `examples/crapi/` holds the setup script and a Compose override that runs
  crAPI without its chatbot. See
  [docs/case-studies/crapi.md](docs/case-studies/crapi.md) (#85).
- A comparison of GrantTrace's approach with Autorize, AuthMatrix, ZAP's Access
  Control Testing add-on and Akto, from their documentation: where requests come
  from, what is expected, how a result is decided, and when another tool fits
  better. It compares approaches, not detection rates. See
  [docs/comparison.md](docs/comparison.md) (#86).

### Changed

- Synchronize package, runtime, Windows distribution and release-workflow
  versions to `2.6.0`, a minor release for the checks and options added since
  2.5.3. The remote `$ref` fetcher's User-Agent now follows the runtime version
  instead of a hard-coded `2.5.3`. Refresh release documentation and the example
  reports.
- Rewrite the README as an English project page, with a Chinese translation in
  `README.zh-CN.md`: what GrantTrace does and a quick start first, a table of the
  checks with what each needs, and a plain list of what is not supported. Mass
  assignment is described as demo-only, as it is for external APIs. The report
  screenshot is retaken from the 2.6.0 demo, a confirmed-finding screenshot is
  added, and the README no longer states a release status that each release had
  to update. Chinese documentation links back to the Chinese README (#79).
- Report BOLA reasons in English, like every other check. The JSON `reason`,
  finding `details` and per-response `reason` evidence of BOLA checks were the
  only Chinese reasons; the HTML report shows the same text. Verdicts,
  `reason_category` and evidence fields are unchanged, and Chinese denial
  messages returned by a target API are still recognized. Consumers that
  matched the Chinese text should match the verdict or `reason_category`.
  Offline validation messages no longer append a Chinese note. The HTML
  report's interface text stays Chinese (#57).
- Store every text file with LF line endings (`.gitattributes` now normalizes
  them; the Windows portable build still writes CRLF for its batch launcher),
  and name 13 test modules after the behavior they cover instead of the PR or
  release that added them. No runtime change (#58).
- Regenerate the example reports in `examples/` from the built-in demo. They
  were still the 2.5.3 output, with Chinese BOLA reasons and without the newer
  statistics, and showed PATCH results that a CLI scan of an external target no
  longer produces, because such scans stop PATCH checks before any write.
  `scripts/verify_examples.py --update-examples` now copies a fresh
  `granttrace demo` run after verifying the CLI scans, and a new test fails when
  the committed examples no longer match a fresh demo run. No runtime change (#70).

### Performance

- Parse each response once and reuse comparison data in BOLA evaluation, cache
  key normalization, precompile evidence scrubbing patterns and skip redundant
  path resolution while resolving schemas. Outputs are unchanged; on 150 KB
  responses and 300-operation specifications these paths run about twice as
  fast (#50).
- Reuse response assessments across BOPLA field rules: ten rules on a 496 KB
  response took 271 ms and now take 14 ms, with identical decisions (#55).

### Fixed

- Recognize RFC 9457 (RFC 7807) Problem Details bodies as clean 401/403 denials.
  connexion sends them as `application/problem+json`, for example `{"type":
  "about:blank", "title": "Unauthorized", "status": 401, "detail": "No
  authorization token provided"}`, and ASP.NET Core and Spring can be configured
  to. GrantTrace treated these members as possible business data, so a scan of
  VAmPI, a deliberately vulnerable API, reported its book BOLA as `SUSPICIOUS`
  instead of `CONFIRMED`, and Broken Authentication on its protected reads as
  `INCONCLUSIVE` instead of `SECURE`: the anonymous denial could not serve as a
  clean baseline. A problem body now counts as a denial only when every member
  is `type`, `title`, `status`, `detail` or a tracing ID, `status` is 401 or
  403, `type` is `about:blank` or an HTTP RFC status link, and `title` and
  `detail` are denial messages. Any other member or text keeps it suspicious,
  including `instance`: the check does not know the request path, so it cannot
  tell whether the URI names the requested resource or another user's. Ordinary
  JSON envelopes also accept a numeric `status` of 401 or 403 and messages such
  as "No authorization token provided" (#80).
- Refuse checks of operations that send a credential in the query string, before
  any request. Each URL is built from the resource owner's parameter values and
  sent by every identity, so an `apiKey` scheme `in: query` (or the RFC 6750
  `access_token` parameter) made the visitor and anonymous requests carry the
  owner's key: against a correctly secured API they appeared to read the owner's
  resource, giving false `SUSPICIOUS` or `CONFIRMED` results. Such checks are now
  `INCONCLUSIVE` (`invalid_input`) with a reason saying query-string credentials
  are not supported, and `--init-config` no longer drafts them as resource
  parameters. Ordinary query parameters, including names such as `page_token`,
  are unaffected (#75).
- Stop refusing GET checks over an optional authentication header that neither
  owner nor visitor configures. A header parameter classified as authentication
  (for example `X-Session-Id`, or an API-key scheme's header) blocked the check
  as `INCONCLUSIVE` unless both identities sent it, even when the specification
  marks it optional, and the reason wrongly said a value was "supplied via
  parameter values". It is now omitted, like an optional authentication cookie.
  A value from `parameter_values` and a header configured for only one of owner
  and visitor are still refused, and a missing required one is refused with a
  reason that says to configure it under `identities.*.headers` (#74).
- Stop sending invented values for optional query parameters that nobody
  configured. Every declared query parameter got a generated value, so a scan
  could request `?as_user=sample_text&status=active&include_deleted=false`:
  such values can filter out the tested resource, make the target reject the
  request or change its behavior, so the comparison no longer measured
  authorization. An unconfigured optional query parameter is now omitted, or
  sent with its declared `default`, as header and cookie parameters already
  were. Required parameters and resource identifiers such as `owner_id` keep
  their previous values (#76).
- Use an identity's `id` for its resource parameter exactly or not at all.
  Lenient integer parsing turned `"007"`, `"1_001"` or `" 1002 "` into 7, 1001
  or 1002, and an id outside the schema (such as `"abc"`, or `"0"` below a
  minimum) was silently replaced by the specification's example value, so the
  check tested a resource the Owner does not own. Such ids now follow the
  canonical rules of `parameter_values`, and a check that cannot use them is
  `INCONCLUSIVE` (`invalid_input`) before any request (#55).
- Ignore non-string media types instead of crashing with `AttributeError`, for
  example a Swagger 2 `consumes: [123, "application/json"]` (#55).
- Reject header parameter values with leading or trailing whitespace, which
  servers strip inconsistently, so the tested value always matches the
  configured one; whitespace inside a value is still allowed (#55).
- Publish secret values discovered while building request headers by atomic
  replacement. The in-place update raced with evidence sanitization in other
  workers and could drop a value from later redaction (#50).
- Report the specific "without precision loss" diagnostic for number parameter
  strings instead of the generic message that replaced it (#50).
- Require TLS 1.2 or later for remote schema fetches (#50).
- Retry rate-limited reads instead of recording them as inconclusive. GET
  requests answered with HTTP 429 (or 503 with `Retry-After`) are retried up
  to twice, honoring `Retry-After` in seconds or as an HTTP date (otherwise
  waiting 1 s, then 2 s), and every worker pauses meanwhile. A requested wait
  beyond 30 s fails closed with the original response. PATCH/PUT are never
  retried. The new `rate_limit_retries` statistic counts retries; a scan of
  the bundled mock target that rate-limits each path's first request now
  reaches the same verdicts as an unlimited one (#53).
- Enforce the remote `$ref` fetch timeout as an absolute deadline. Socket
  timeouts applied per receive, so a server dripping header or body bytes held
  a 0.3 s fetch for 3 s or longer; a close-delimited body cut off at the
  deadline is no longer accepted as complete (#52).
- Reject remote documents that end before their declared Content-Length, and
  turn malformed HTTP responses and over-nested JSON into per-reference
  resolution failures instead of errors that aborted the whole scan (#52).
- Check the IPv4 destination embedded in 6to4, Teredo and NAT64 addresses and
  block IPv4-compatible, local-use NAT64 and site-local IPv6 ranges. CPython
  releases before its 2024 `ipaddress` update (e.g. 3.9.19, 3.12.3) treated
  6to4 addresses embedding 169.254.169.254 or 127.0.0.1 as global (#52).
- Report a path item whose remote `$ref` fails as `INCONCLUSIVE`
  (`unresolved_reference`), as documented, instead of a skipped "UNKNOWN"
  method that `--fail-on-error` did not count (#52).
- Reject `--remote-ref-host` values that can never match a `$ref` URL host:
  a scheme, port, path, credentials, wildcard, whitespace, non-ASCII
  characters (use the IDNA form) or an empty value. Such values were accepted
  and then authorized nothing, so every remote reference failed later as
  "not in the authorized allowlist". The CLI exits 2 and names the value. IPv6
  literals are compared in canonical form, with or without brackets.
- Bound YAML anchor/alias expansion in local specifications, referenced YAML
  files and remote `$ref` documents. A ~1 KB alias "bomb" previously stalled
  parsing for 13 s or more (merge keys inside `yaml.safe_load` itself); aliases
  may now add at most max(250,000, 10 x the document's own nodes) nodes, and
  recursive aliases are rejected before any object is built or request is sent (#51).
- Fail closed before external CLI PATCH tests when authoritative resource state
  cannot be independently observed; write flags, mappings and a declared strong
  readback cannot supply that proof. Existing CLI/config syntax remains accepted.
- Check initial, post-write and restored HTTP documents against actual backing
  state in the owned disposable Demo. Retain global write halt on unavailable
  or contradictory restoration evidence, including queued concurrent callers.
- Preserve and retest both original unmarked-cache counterexamples; distinguish
  generic HTTP blocking from state-backed fixture detection statistics.

- PR #42 follow-up review: reject explicitly aged/stale state evidence, require
  previously observed business structure before confirming persistence, and
  serialize direct write-audit calls so waiting callers observe recovery failures.
- Add independent adversarial regressions and disclose two unresolved unmarked
  stale-response probes; distinguish statement, branch and combined code coverage.
- Require complete HTTP 200 JSON state readbacks without Content-Range before
  using them as PATCH snapshots, persistence evidence or restoration evidence.
  Preserve generic write acknowledgement handling, recovery and fail-closed write halting.
- Retain strong Owner-object matches in 4xx/5xx response bodies as suspicious
  leads only, without changing confirmation or SARIF export requirements.
- Include explicitly readOnly fields with ordinary names in mutation candidates;
  configured field mappings, write opt-in, allowlists and reversible snapshots still gate execution.
- Prefer a declared JSON consumes format for Swagger 2 bodies and explain more
  existing preflight exclusions in offline plans.
- Add fixed-truth loopback acceptance scenarios, regression tests and a source-linked
  capability audit with before/after measurements. No new vulnerability class is implemented.

### Maintenance

- Restructure the largest modules and functions without changing behavior
  (#59 to #69). Snapshot tests of the JSON, HTML and console output of mock-target
  scans came first and passed unchanged through the series; a deliberate output
  change regenerates them with `GRANTTRACE_UPDATE_SNAPSHOTS=1` (#59).
  `core/auditor.py` shrank from 2283 to 1499 lines: HTTP transport moved to
  `core/transport.py`, request construction to `core/request_builder.py`, and
  result recording and coverage to `core/results.py` (#61, #62, #63).
  `core/config_validator.py` shrank from 1735 to 250 lines: its checks moved to
  the `core/config_validation/` package, one module per configuration section,
  and `ConfigValidator` and its result types are still imported from
  `core.config_validator` (#65). The mass-assignment check, request header
  construction, readback validation, schema value validation, the CLI `main`,
  BOLA evaluation and the HTML report were split into smaller steps (#62, #63,
  #64, #66, #67, #68, #69). Moved code is unchanged apart from names. Most
  splits were compared with the previous code over large random inputs, and the
  CLI over 34 command lines, with identical results; new tests cover the
  per-field branches of the mass-assignment check. The seven hash-pinned write
  methods are untouched, and a new test fails if production code uses another
  module's private member (#60).
- Split `ConfigValidator.validate` (220 lines) into named steps with one
  section runner instead of five copies of the same error handling. A
  differential run over 40,000 mutated configurations gave identical results
  (#77).
- Code that imports `core` directly needs these changes; the CLI and
  `granttrace demo` are unaffected:
  - Helpers used across modules lost their leading underscore, and the old
    names were removed: `ResponseDiffEngine.assess_response`,
    `assessment_evidence`, `normalise_key`, `is_request_metadata_key` and
    `denial_body_is_clean`; `AuthorizationEvidence.assess`, `valid`,
    `private_values` and `clean_denial`; `SmartDataGenerator.parameter_schema`
    and `is_resource_identifier`; `APISentinelAuditor.identity_headers`. The new
    `APISentinelAuditor.secret_values()` returns an immutable snapshot of the
    published secrets (#60).
  - `RETRYABLE_METHODS`, `RATE_LIMIT_RETRIES`, `RATE_LIMIT_BACKOFF` and
    `MAX_RETRY_WAIT` moved from `APISentinelAuditor` to
    `core.transport.HttpTransport`. The redirect handler is
    `core.transport.NoRedirectHandler` (was `core.auditor._NoRedirectHandler`),
    and the auditor's opener is `_transport.opener` (was `_opener`) (#61).
  - `request_delay`, `request_timeout` and `max_response_bytes` are read-only
    properties of `APISentinelAuditor`. Pass them to the constructor: assigning
    them afterwards raises `AttributeError` (#61).
  - `_http_request` and `_authoritative_patch_state` are documented extension
    points and keep their names and signatures (#60).
- Documentation: the v2.5.3 post-release acceptance records (#36 to #41), user
  documentation synced with merged behavior (#54), the contributing guide's
  output checks (#72) and the first release-preparation record (#78). Before
  release, SECURITY.md, the command-line reference and the configuration guide
  now state that write checks against an external target stop before any write;
  the package description no longer lists mass assignment, which only the
  built-in demo performs; the command-line reference documents `--workers` and
  `--timeout`; a Code of Conduct (Contributor Covenant 2.1) is added; and the
  Windows guide describes the released state (#87).

## 2.5.3 - 2026-10-15

### Fixed

- [PR #33](https://github.com/ysc070528/granttrace/pull/33): recognize complete
  authentication and permission denial messages, including JWT denials, without
  treating rejected responses containing business data as clean denials. Explain
  Owner, Visitor self-resource and Anonymous evidence and missing prerequisites;
  retain conservative BOLA / IDOR confirmation requirements.
- Validate selected BOLA policies before HTTP requests and accept the existing
  `items[].id` trusted-evidence selector syntax in configuration validation.
- Count actual transport attempts and distinct method/path operations for
  attempted and conclusive coverage. Exclude zero-request preflight outcomes
  and recovery rows from endpoint coverage; explain skip and evidence categories
  in reports. `SUSPICIOUS` and `INCONCLUSIVE` remain non-conclusive.
- Apply read-only side-effect checks using operation identifiers, paths,
  summaries and descriptions during BOLA preflight, dry-run planning and final
  HTTP execution. Reject unsafe independent readbacks before any PATCH.
- [PR #34](https://github.com/ysc070528/granttrace/pull/34): validate each concrete
  GET / HEAD path, including the target base path, before route-cache lookup and
  transport. Reject ambiguous encodings, invalid UTF-8, dot/matrix-dot segments,
  repeated slashes, boundary encoded slashes, backslashes and control characters.
  Apply the same guard to BOLA, offline plans and PATCH readbacks without rewriting
  URLs; ordinary supported encoded identifiers remain supported.

### Changed

- Reuse cached immutable read-safety metadata and route patterns from PR #33
  while continuing to validate every concrete URL before requests.
- Synchronize package, runtime, Windows distribution and release-workflow
  versions to `2.5.3`; refresh release documentation and generated loopback
  examples. This release preparation introduces no new detector or API behavior.

Static read-safety checks do not prove that every GET is harmless. Verification
scope and remaining post-release acceptance are recorded in [VERIFICATION.md](VERIFICATION.md).

## 2.5.2 - 2026-10-05

### Maintenance

- Documentation / distribution metadata maintenance release: package the current
  README for the PyPI project page, retaining the corrected Windows download,
  unsigned-program notice, macOS / Linux installation and workflow explanation.
- Align package/runtime versions and Windows portable filenames, launcher,
  bundled instructions and release workflow metadata at `2.5.2`.
- No changes to BOLA / IDOR / Mass Assignment detection, the security model,
  default read-only behavior, CLI semantics or core implementation.

## 2.5.1 - 2026-10-05

### Fixed

- Reject unsafe Merge Patch probes before writes when the original state cannot be restored exactly.
- Preserve array record associations during BOLA comparison to avoid overstating confirmed authorization bypasses.
- Harden report target/metadata redaction for known credentials and prevent report outputs from overwriting specification, configuration, or loaded local `$ref` inputs.
- Improve local and conditional schema resolution plus configuration-to-spec operation validation.
- Preserve legacy v2.5.0 scalar parameter configurations while applying strict schema-aware normalization and validation for canonical integer, number, and boolean values.
- Preserve Swagger 2.0 `uniqueItems` parameter constraints during schema extraction so duplicate configured arrays fail validation before requests.

## 2.5.0 - 2026-10-04

### Added

- Export SARIF 2.1.0 with `--export-sarif`, alongside HTML and JSON reports.
  Only existing CONFIRMED findings produce results: BOLA / IDOR maps to
  `GT-BOLA-001` / `CWE-639`, and Mass Assignment to `GT-MASS-001` / `CWE-915`.
  A safely represented OpenAPI file inside the workspace supplies the artifact
  location for GitHub Code Scanning; no source lines or endpoint files are invented.
- Add safe cURL reproduction templates and copy buttons to confirmed HTML finding
  cards. Use the actual tested URL and confirmed injected payload where safe,
  Visitor credential placeholders, POSIX shell quoting and `curl --globoff`.
  Clipboard fallback supports offline reports; manual selection works without
  JavaScript. Real credentials never enter the templates, including when sensitive
  report evidence is enabled.
- Guide configuration onboarding from draft generation and manual review through
  validation, a local dry-run and a read-only first real scan. Distinguish
  config-only from spec-aware validation, summarize dry-run counts, and format
  next-step commands safely for POSIX shells or PowerShell.

### Changed

- Align README, configuration and advanced guidance with the first API onboarding
  flow and the SARIF / cURL outputs, without changing configuration formats.
- Explain validation scope, warnings and dry-run write eligibility more clearly.
  An active PATCH configuration is separate from enabling active execution;
  the recommended first real scan remains read-only.
- Promote the release source to `2.5.0` across package metadata, runtime version
  and generated examples; prepare the release checklist and OIDC workflow for
  the new tag without publishing it during release preparation.

### Security / Safety

- Preserve BOLA / IDOR verdicts and Mass Assignment detection criteria, default
  read-only auditing, and the existing TLS / HTTP / redirect / proxy boundaries.
- Active PATCH still requires explicit `--allow-write-tests`, an explicit write
  allowlist, independent GET readback, original-state snapshots, rollback and
  rollback verification. Failed recovery still halts further writes.
- SARIF, cURL templates and onboarding output do not expose real credentials;
  onboarding also omits configured resource values. Workspace-external specs
  never expose absolute local paths in SARIF.
- Validation and dry-run remain offline; dry-run sends zero requests. No active
  POST / PUT testing or automated OAuth / login is added.

### Quality

- Retain the 486-test baseline, Python 3.9 / 3.12 / 3.14 CI, blocking mypy and Ruff,
  Runtime dependency audit, CodeQL and the branch-aware coverage gate of 80%.
- Fresh release-prep acceptance passes all 486 tests with **82.78%** branch-aware
  local coverage, mypy reporting no issues in 18 source files, Ruff and the runtime
  dependency audit. All six bundled business scenarios match their expected
  outcomes; JSON / YAML scans restore the full mock database. A fresh wheel
  installed outside the checkout passes both demo modes and verifies version
  `2.5.0`, read-only 0 PATCH, active rollback and local server shutdown. See
  [VERIFICATION.md](VERIFICATION.md) for the exact scope and remote check results.

## 2.4.1 - 2026-10-03

### Added

- Add `granttrace demo` with packaged OpenAPI, configuration and fictional mock
  data, so an installed wheel can demonstrate identity comparison, BOLA / IDOR,
  Mass Assignment, independent readback and rollback verification outside a Git
  checkout without user credentials or external API access.
- Start the disposable mock on a dynamic loopback port, close it on completion
  or failure, and retain HTML / JSON reports in a unique output directory.
- Add `--output-dir` and optional `--read-only` controls for the built-in demo.

### Changed

- Put the single-command installed-package demo before the source-checkout
  walkthrough and retain configuration onboarding and safety boundaries. During
  release preparation, distinguish the upcoming package from the published stable
  version and do not claim an unpublished PyPI release is available.
- Give missing spec/config files and offline configuration failures a concise
  next step; an empty write allowlist still sends no PATCH requests.
- Promote the 2.4.1.dev0 development package to 2.4.1 consistently across runtime,
  package metadata and generated reports; update the release acceptance checklist.

### Quality

- Resolve the existing 20 mypy errors in six files using accurate annotations and
  type narrowing, without new suppression directives or weaker mypy settings.
- Make mypy a blocking CI check and add a minimum 80% branch-aware coverage gate.
- Add weekly Dependabot checks for pip dependencies and GitHub Actions, without
  automatic merging; exclude the release workflow from dependency updates.
- Verify installed demo resources, source-independent startup, both demo modes,
  complete database restoration and local server shutdown.

### Security / Safety

- The demo accepts no external target or user credentials. Its active PATCH checks
  run only against bundled, disposable data on a dynamic `127.0.0.1` server.
- Keep auditing users' own APIs read-only by default; `granttrace demo --read-only`
  sends no PATCH requests.
- Preserve the BOLA / IDOR and Mass Assignment detection criteria, explicit write
  allowlists, independent GET readback, original-state snapshots and rollback
  verification. Failed recovery still blocks subsequent writes.
- Keep the existing `granttrace --spec ...` CLI, TLS / HTTP / redirect / proxy
  safety boundaries and evidence minimisation unchanged.

## 2.4.0 - 2026-10-03

### Added

- Generate offline OpenAPI configuration drafts and missing-input checklists;
  reject unresolved drafts and refuse to overwrite existing files.
- Add offline HTML report search/status filters and compact severity labels.
- Support strict OpenAPI style/explode and Swagger collectionFormat parameter
  serialization in scans/readbacks, including arrays and lowercase booleans;
  decline unsupported or ambiguous formats before sending requests.
- Add explicit per-pair expected_visitor_access for legitimate sharing/admin
  reads, recorded as AUTHORIZED, and six local authorization truth fixtures with
  false-positive/false-negative accounting.
- Add mandatory Ruff checks, real unittest branch coverage with text/XML/JSON
  evidence, runtime dependency auditing with pip-audit, and a Python CodeQL
  workflow. Keep mypy advisory while recording existing type debt.
- Add simple issue templates and contribution guidance with private vulnerability
  reporting and reminders to exclude credentials and sensitive target data.

### Changed

- Promote the previously identified 2.4.0.dev0 development build to 2.4.0 across
  runtime, package metadata and reports; retain api_sentinel.py and
  APISentinelAuditor compatibility.
- Use granttrace_report.html when no output path is supplied and align package
  description, version status and GrantTrace branding.
- Keep a concise five-minute README walkthrough, add identity/readback/restoration
  highlights, and preserve the visible report preview and detailed guide links.
- Explain identity/resource access, changed fields, restoration and next steps
  before raw evidence. JSON report schema is version 2.
- Remove tests' dependence on untracked config.json; automate JSON/YAML mock
  restoration and clean wheel installation outside the checkout in CI.
- Maintain reproducible release verification and local-output ignore rules;
  remove an unused demo image while preserving the report preview.
- Include example configuration, guides and verification scripts in the source
  distribution so its documented local checks can be reproduced.

### Security / Safety

- Preserve default read-only auditing and explicit allowlisted JSON PATCH checks;
  active POST/PUT checks and automated authentication are not added.
- Preserve independent GET readback, original-state snapshots, finally-protected
  restoration and rollback verification. Failed recovery halts subsequent writes.
- Preserve TLS verification by default, explicit non-loopback HTTP opt-in and
  minimized/redacted evidence by default.
- Retain denial, anonymous-leak and invalid-baseline boundaries without changing
  the BOLA / IDOR or Mass Assignment detection criteria during release preparation.

Historical release tags and assets, including v2.3.1, remain unchanged.

## 2.3.1 - Verified authorization, snapshot and credential fixes

- Require trustworthy, clean anonymous rejection before a visitor-denial branch
  can produce endpoint-level SECURE; leaked business data remains suspicious.
- Reject non-standard JSON constants and overflowing floats in response parsing.
  Validate the original snapshot and finite request payloads before any PATCH;
  preserve recovery when a post-write readback is invalid.
- Redact component values from request Cookie headers, including names such as
  path/domain/secure/version, quoted/encoded echoes and known numeric credentials.
- Align readback parameter arrays, elements and override mappings between the
  editor schema, semantic validator and runtime.
- Load the same JSON/YAML specification authentication context in configuration
  validation and scanning; reject explicit invalid specifications cleanly.
- Validate the effective CLI write allowlist against its own readback mappings.
- Add 45 regression tests across four release modules; all 223 tests pass with
  real PyYAML installed. Repeat complete CLI mock audits for JSON and YAML and
  confirm full database restoration.
- Build/install the 2.3.1 wheel and smoke-test its installed console entry point;
  refresh sample reports and record current verification separately from history.

## 2.3.0 (v2.3.0-final) - Configuration validation, authoritative identity rules, and release hardening

- **Authoritative Configuration Validator (`core/config_validator.py`)**:
  - Implemented offline semantic validation engine for `config.json` without external network requests.
  - Added `--validate-config` CLI flag for pre-flight validation (exit code 0 for valid, 2 for invalid), without target-network requests or state-changing target actions.
  - Normal CLI scanning automatically runs the authoritative preflight check, rejecting invalid configurations before creating the auditor or sending any HTTP requests.
  - Enforced single canonical format for operation keys (`<METHOD> /<path>` with strictly single space), consistent case handling, and spelling error suggestions (Levenshtein distance).
  - Implemented symmetric two-way path collision detection (`paths_collide`) between `ignore_readback_paths` and written/readback paths across both validator and transaction rollback.
  - Unified authentication header recognition rules between Validator and Auditor, standardizing `session`, `credential`, custom `auth_header_names`, and OpenAPI-declared security schemes.

- **Schema and Exemplary Assets**:
  - Added standard `config.schema.json` (JSON Schema Draft-07) for editor autocomplete, hover documentation, and structural validation.
  - Added comprehensive `config.example.json` with `$schema` linkage, sample identities, readbacks, and BOLA policies.

- **Security and Robustness Hardening**:
  - Bound recursion depth (`MAX_RECURSION_DEPTH = 15`) and explicitly reject non-standard JSON numeric values (`NaN`, `Infinity`).
  - Strict credential sanitization across all diagnostic outputs (`Actual`, `Expected`, errors) and stripped CR/LF/control characters to mitigate known log-injection paths.

- **Core Detection Behavior Compatibility**:
  - No intentional behavior changes were made to BOLA decisions, snapshot recovery, diff, generator, or parser logic in this release; all existing regression tests continue to pass.

- **Test Suite Expansion**:
  - Total automated tests expanded from 118 to 178 (all 178 passing, 0 failures, 0 errors).
  - Added 22 offline configuration validation tests (`tests/test_config_validation.py`).
  - Added 20 security and sanitization tests (`tests/test_rc2_security_hardening.py`).
  - Added 18 strict regression counterexample tests (`tests/test_rc3_hardening.py`).

- **Packaging Hygiene and Metadata**:
  - Standardized Python package version in `pyproject.toml` to PEP 440 compliant `2.3.0`, with GitHub / ZIP delivery tag designated as `v2.3.0-final`.
  - Purged all build artifacts, temporary test reports (`API_Security_Report.html`, `result.json`), and caches (`__pycache__`, `*.pyc`, `.pytest_cache`, `.git`) from the distribution archive.

## 2.2.0 - Regression-driven safety fixes

- Snapshot/recover complete written fields, objects and arrays using original
  business values; compare the full readback state, including derived changes.
- Recover after mutation/readback exceptions, guard recovery's own exceptions,
  and stop later writes on failed verification or asynchronous acceptance.
- Require configured strong readback consistency for unchanged-write SECURE.
- Do not mistake 403-with-data, historical denial text, anonymous private
  increments, or undeclared public access for access-control enforcement.
- Compare effective authentication headers; exclude request/trace echoes from
  identity evidence and support explicit trusted response resource_id_paths.
- Probe readOnly privilege fields while excluding them from ordinary baselines.
- Recursively validate samples, intersect allOf constraints and reject invalid
  baselines. Resolve 3.1 ref siblings in their original contexts; reject ambiguous
  3.0/Swagger structural siblings and missing pointers instead of losing fields.
- Propagate supported media types, rejecting unsupported JSON Patch arrays.
- Bound/redact bodies, URLs, known credentials, error text and result metadata.
- Add zero-check CI failure, coverage/suspicious gates, no-network dry-run and
  case-sensitive CLI allowlist replacement.

Migration: PUBLIC needs explicit policy; unchanged active checks need strong
readback consistency. Rewrite 3.0 structural ref siblings as allOf. Full-state
verification may require explicitly identifying harmless volatile fields. These
checks do not establish a universal rollback or privacy guarantee.

## 2.1.0 - Safety hardening

- Made read-only auditing the default and limited active mutations to explicitly
  allowlisted JSON `PATCH` operations.
- Added independent read-before/write/read-after/rollback verification, retrying
  readback and treating asynchronous or ambiguous outcomes as errors.
- Reworked BOLA decisions around owner, cross-visitor, anonymous, and distinct
  visitor-self baselines. Matching JSON structure alone is never confirmation.
- Added explicit `CONFIRMED`, `SECURE`, `PUBLIC`, `SUSPICIOUS`, `INCONCLUSIVE`,
  `SKIPPED`, and `ERROR` results with honest attempted/conclusive coverage.
- Enabled TLS verification by default, blocked redirects, capped response sizes,
  added global throttling, and restricted non-loopback clear-text HTTP.
- Added default evidence minimisation, secret/PII redaction, hashes, and HTML
  escaping.
- Expanded OpenAPI parsing to JSON/YAML, safe local external references,
  recursive schemas/compositions, and parameter override semantics.
- Added constraint-aware parameters, valid request baselines, and one-field
  nested mass-assignment mutations.
- Added packaging metadata, CI, an Apache-2.0 license, security guidance, and a
  standard-library regression suite.

The bundled mock remains intentionally vulnerable in one BOLA route and one
mass-assignment route so the end-to-end flow can be verified safely on loopback.

## Release comparisons

- [Unreleased](https://github.com/ysc070528/granttrace/compare/v2.8.1...HEAD)
- [2.8.1](https://github.com/ysc070528/granttrace/compare/v2.8.0...v2.8.1)
- [2.8.0](https://github.com/ysc070528/granttrace/compare/v2.7.1...v2.8.0)
- [2.7.1](https://github.com/ysc070528/granttrace/compare/v2.7.0...v2.7.1)
- [2.7.0](https://github.com/ysc070528/granttrace/compare/v2.6.0...v2.7.0)
- [2.6.0](https://github.com/ysc070528/granttrace/compare/v2.5.3...v2.6.0)
- [2.5.3](https://github.com/ysc070528/granttrace/compare/v2.5.2...v2.5.3)
- [2.5.2](https://github.com/ysc070528/granttrace/compare/v2.5.1...v2.5.2)
- [2.5.1](https://github.com/ysc070528/granttrace/compare/v2.5.0...v2.5.1)
- [2.5.0](https://github.com/ysc070528/granttrace/compare/v2.4.1...v2.5.0)
- [2.4.1](https://github.com/ysc070528/granttrace/compare/v2.4.0...v2.4.1)
- [2.4.0](https://github.com/ysc070528/granttrace/compare/v2.3.1...v2.4.0)
- [2.3.1](https://github.com/ysc070528/granttrace/releases/tag/v2.3.1)
