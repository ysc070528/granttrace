# Security Policy

[中文](SECURITY.zh-CN.md) · [Back to the README](README.md)

## Supported Versions

| Version | Supported |
|---|---|
| `3.0.x` | Supported from the `3.0.0` release on ([releases](https://github.com/ysc070528/granttrace/releases)) |
| `2.8.x` | Security fixes only, until 2027-06-30 |
| `< 2.8` | Unsupported |

### 2.8.x security maintenance

- **Scope.** A `2.8.y` patch release fixes only security defects of GrantTrace
  itself that affect a published `2.8.x` release: a result that can conclude
  `SECURE` (or `RESOLVED` in `granttrace diff`) without authorization evidence,
  a configured credential or redacted evidence written to a report or the
  console, or a request the read-only request policy should have refused.
  Each fix is the smallest backport of the `3.x` fix with its regression
  tests. No features, commands, configuration keys, package layout changes or
  other `3.x` behaviour changes are backported, and other bugs are fixed in
  `3.x` only.
- **Release.** A `2.8.y` release is published like any release (Git tag,
  GitHub Release with the Windows portable ZIP, PyPI), with a changelog entry
  naming the affected versions.
- **End of support.** After 2027-06-30 no further `2.8.x` release is made,
  and reports about `2.8.x` are answered with the `3.x` fix. The date can be
  extended, not brought forward. Upgrade to `3.0.x` once it is published
  ([upgrade notes](https://github.com/ysc070528/granttrace/blob/main/docs/advanced.md#upgrading-from-2x-to-30)); until then,
  use the latest `2.8.y`.
- Releases before `2.8.0` get no fixes: upgrade.

## Reporting a Vulnerability

To report a vulnerability in GrantTrace itself, use GitHub's
[Private Vulnerability Reporting](https://github.com/ysc070528/granttrace/security/advisories/new)
form rather than opening a public issue. Include the affected version, minimal
redacted reproduction steps, and security impact; never include real credentials
or production target data. Maintainers aim to acknowledge private reports within
72 hours and coordinate disclosure once a fix is ready. If the form is
unavailable to your account, contact the maintainer to request a private channel
without disclosing vulnerability details publicly.

## Safe Operation & Request Policy

GrantTrace sends requests to the target named on the command line. Use it
only against systems for which you have explicit authorization.

A scan of a target other than a loopback address (`localhost`, `127.0.0.0/8`,
`::1`) needs identities from `--config`. Without them the CLI refuses before
sending any request, instead of falling back to the built-in mock identities,
which exist only for the bundled mock server.

The default mode does not execute mutation checks. Since 2.6.0, write checks
against a target named on the command line also stop before any write: GrantTrace
cannot independently verify an external API's authoritative resource state, so
even with `--allow-write-tests`, an explicit write allowlist, readback mappings
and `consistency: "strong"`, allowlisted PATCH and PUT checks are reported as
`INCONCLUSIVE` (`unverified_state_authority`) and send nothing. The built-in demo,
which owns its data, is the only place the full flow runs. DELETE is never sent.
A POST is sent only for the read-only BOLA comparison, and only when the
operation's policy declares `read_only: true` with an explicit request body, its
operationId leads with a read action (or the operation is listed in
`read_authorizations`), and neither its metadata nor its concrete path names a
mutation. These checks refuse obviously state-changing operations but cannot
prove that a POST has no side effects: declare `read_only` only for operations
you have confirmed change nothing. A POST is never retried.

A GET or HEAD is sent only to a documented operation whose operationId carries
read evidence (leading with a read verb, or pairing an action homograph with an
object it reads) and whose summary, if present, does not name a write the
policy recognises. A summary never turns an UNKNOWN operation into a read
(though when the operationId leads with a read verb it can disambiguate a
clearable path homograph, recorded as `specification_metadata_clearance`): a
write it describes in words outside the policy's vocabulary, or in the passive
voice, is not recognised.
An operation without that evidence (UNKNOWN) is refused unless you authorize it
with `read_authorizations` (one operation per entry) or
`--authorize-unverified-reads` (every UNKNOWN GET and HEAD). An authorization
is your judgement that the operation only reads; it never releases a path,
query, body or method-override signal, and the plan, the JSON and HTML reports
and the console list every operation sent without the policy's own read
evidence, with its `authorization_source`. Specification wording is untrusted:
an operation whose metadata describes a read can still change state. See
[docs/read-only-request-policy.md](docs/read-only-request-policy.md).

A target URL whose path names an action in any segment
(`https://host/x/delete-all/api/v1`) is refused before any request, because
every request is sent below it. `--allow-action-target-path <target path>`
authorizes exactly that path; the plan and the report record the authorization,
and every request below the target is still checked.

## Active Write Safeguards (Built-in Demo Only)

Where the flow does run, every operation must be in the explicit write
allowlist, and active checks require a JSON request schema plus a configured GET
readback endpoint and explicit field mapping. When a change is observed, the
scanner attempts to restore the original value and verifies the restoration. A
rollback failure is reported as an error and must be investigated immediately.

Since version 2.2, GrantTrace snapshots complete written containers and arrays, using observed
business values instead of generated examples. Every possibly committed mutation
passes through finally-protected recovery, including decode/readback exceptions.
Recovery errors or HTTP 202 halt subsequent writes. Verification compares the
entire readback document, not only payload fields. Explicit ignore_readback_paths
may exclude known harmless volatile fields, but cannot overlap written snapshots.
Never ignore privilege/derived-permission fields to make verification pass.

This is not a database transaction. Forced termination, concurrent changes,
late asynchronous work, logs, notifications and state not exposed by readback
cannot be undone generically. Use disposable, isolated test resources. Only
declare consistency=strong after checking the actual server/cache behavior;
unchanged eventual or unspecified readback cannot establish SECURE. Restoration
verification describes observed state, not a guarantee about all future state.

Only object application/json and application/merge-patch+json are implemented.
JSON Patch arrays, arbitrary vendor JSON and non-restorable Merge Patch null
object members are not sent. Explicit CLI write selections replace the config
allowlist; paths are case sensitive. Use --dry-run to inspect local scope without
target requests. In CI, use --fail-on-error and an appropriate --min-coverage;
--fail-on-suspicious also gates unresolved findings. Zero-check scans are not
security passes.

## Transport, TLS & Report Privacy

TLS certificate verification is enabled by default. Use `--insecure` only for
an isolated test environment. Plain HTTP is accepted automatically only for
loopback targets; other HTTP targets require `--allow-http`. Ambient
`HTTP_PROXY` / `HTTPS_PROXY` environment variables are ignored by default so
test credentials are not forwarded to untrusted local proxies unless
`--trust-env-proxy` is passed explicitly.

Reports contain minimized and redacted evidence by default, and HTML reports
embed a strict offline `Content-Security-Policy` (`default-src 'none'`). The
`--include-sensitive-evidence` option keeps response bodies, personal data and
query values in the HTML and JSON reports; use it only when the reports will be
stored with access controls appropriate for the target data, since they are
written with the process's default file permissions. The credentials GrantTrace
itself sends (tokens, authentication headers, session cookies and credential
parameters), and their URL, JSON, base64 and decoded HTTP Basic forms, are
redacted from every report with or without the option, and since 2.8.2 the
digests a report records are taken after those forms are replaced. This covers
the echo shapes listed in
[report privacy](docs/advanced.md#报告隐私与---include-sensitive-evidence),
not every transformation a server can apply; read its limits and treat every
report as sensitive.

Non-JSON/broken bodies are omitted by default and represented by hashes. URL
query values, known credentials and common secret fields are sanitized at result
boundaries. This is not a universal PII detector: arbitrary private free text,
path identifiers and unrecognized business fields may remain. Treat minimized
reports as sensitive too.

