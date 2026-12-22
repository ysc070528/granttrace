# Command line, results and migration

[中文](advanced.zh-CN.md) · [Back to the README](../README.md)

## Commands

| Command | What it does | Sends requests |
|---|---|---|
| `granttrace demo` | Runs the built-in demo against a disposable local API; needs no specification, configuration or credentials | Only to its own loopback server |
| `granttrace init --spec SPEC CONFIG.json` | Drafts a configuration and a review checklist from the specification | No |
| `granttrace validate --spec SPEC --config CONFIG` | Checks the configuration against the specification | No |
| `granttrace plan --spec SPEC --config CONFIG` | Shows the request plan (JSON on stdout or `--export-json`) | No |
| `granttrace scan --spec SPEC --config CONFIG --target URL` | Runs the read-only scan; `--target` is required | Yes, read requests to the target |
| `granttrace diff BASELINE.json CURRENT.json` | Compares two JSON reports, with an optional CI gate | No |

`granttrace <command> --help` lists the options of one command. Each command
accepts only the options that apply to it, so a typo or an option meant for
another command is a usage error (exit code 2) instead of being ignored.

The 2.x flag form still works and behaves as before, apart from the required
target: `granttrace --spec SPEC --init-config FILE` is `init`,
`--validate-config` is `validate`, `--dry-run` is `plan`, and the form without
any of them is `scan`. New scripts should use the commands.

## Common options

| Option | Meaning |
|---|---|
| `--target URL` | Base URL of the authorized test API. Required by `scan`; there is no default. Scanning a target other than loopback (`localhost`, `127.0.0.0/8`, `::1`) also needs identities from `--config`; otherwise the run stops with exit code 2 and sends nothing, instead of using the mock's built-in identities. `plan` accepts it to check the target path; without it, the plan uses a loopback placeholder |
| `--config FILE` | Identity, parameter and policy configuration; see the [configuration guide](configuration.md). Strings under `identities` can read environment variables as `${NAME}` |
| `--insecure` | Disables TLS certificate verification, for isolated test environments only |
| `--allow-http` | Allows clear-text HTTP to a target that is not loopback |
| `--trust-env-proxy` | Lets requests use `HTTP(S)_PROXY` from the environment; off by default so test credentials are not forwarded through a local proxy by accident |
| `--allow-action-target-path [TARGET_PATH]` | Authorizes a `--target` with a path segment that names an action (such as `/x/delete-all/api/v1`), which is refused by default. Give the exact target path (recommended); a different path is still refused. Without a value, the configured target's path is authorized. It covers only the target base path; every request below it is still checked, and the plan and report record it in `target_path_authorization` |
| `--authorize-unverified-reads` | Explicitly authorizes every GET/HEAD operation without consistent read evidence (UNKNOWN); each is listed as `operator_blanket` in the plan, the report and the console. It does not authorize POST and never releases a write signal; to authorize single operations use `read_authorizations` in the configuration (see [read authorizations](configuration.md#read-authorizations-read_authorizations)) |
| `--workers`, `-w` | Number of concurrent read-only checks; default 4 |
| `--timeout` | Per-request timeout in seconds, including the total time to read the response stream; default 6 |
| `--delay` | Minimum interval between requests, shared by all workers (seconds, default 0.05). When the target answers HTTP 429 (or 503 with `Retry-After`), a GET read is retried at most twice after `Retry-After` (1 and 2 seconds without the header) while every worker pauses; a requested wait longer than 30 seconds is not retried and the result stays inconclusive. PATCH / PUT are never retried |
| `--max-response-bytes` | Maximum bytes read from one response |
| `--allow-remote-refs` | Allows fetching remote `$ref` documents in the specification over HTTPS; off by default and only together with `--remote-ref-host`. `plan` and `validate` never go online even with it; see [remote references](remote-references.md) |
| `--remote-ref-host HOST` | Authorizes one host for remote `$ref` fetching, matched exactly, host name only. A value with `https://`, a port, a path, credentials or a wildcard is an error (exit code 2); non-ASCII domains must be written in IDNA form (`xn--...`). Repeatable |
| `--output`, `-o` | HTML report path; default `granttrace_report.html` |
| `--report-lang {en,zh-CN}` | Language of the HTML report and its remediation guidance; `en` by default, `zh-CN` for Simplified Chinese (`granttrace demo` too) |
| `--export-json PATH` | Machine-readable JSON report (for `plan`, the plan JSON) |
| `--export-sarif PATH` | SARIF 2.1.0 with CONFIRMED findings only; `scan` only |
| `--quiet`, `-q` | Suppresses the ASCII banner |
| `--fail-on-vuln` | Exit code 1 when a vulnerability is confirmed (exit code 2 conditions such as `--fail-on-error` take precedence) |
| `--fail-on-error` | Exit code 2 on errors, inconclusive results or no conclusive check (takes precedence over exit code 1) |
| `--fail-on-suspicious` | Exit code 2 when a result is suspicious |
| `--min-coverage 80` | Exit code 2 when conclusive endpoint coverage is below the percentage |
| `--include-sensitive-evidence` | Keeps sensitive response evidence (bodies, personal data, query values) in the HTML and JSON reports; off by default. The scanner's own credentials stay redacted in the echo forms, and within the limits, that [report privacy](#report-privacy-and---include-sensitive-evidence) lists |

Write-test options (`--allow-write-tests`, `--write-endpoint "PATCH /path"`)
are still accepted by `plan` and `scan` but are no longer listed in `--help`.
Against a target named on the command line, GrantTrace cannot check the
authoritative resource state, so active PATCH / PUT checks stop before any
write and are recorded as `INCONCLUSIVE` (`unverified_state_authority`); the
complete write flow runs only in the built-in demo. `--write-endpoint` limits
active checks to the given PATCH operations and can be repeated.

At the end of a scan, the console lists the confirmed findings, the results
that need review (with a short reason code) and the number of operations not
tested, by reason. It shows operation keys and fixed codes only; the evidence
is in the reports.

## First-time setup and console guidance

The full setup is in the [configuration guide](configuration.md#first-time-setup).
After `granttrace init`, the console shows the configuration and checklist
paths, what to review, the empty default allowlist and the next offline steps.
A draft that still contains `_granttrace_draft` or `__GRANTTRACE_INPUT__:`
cannot be validated, planned or scanned. An excerpt of the guidance on a POSIX
platform (paths follow your input):

```text
[SAFE DEFAULT] write_allowlist is empty. No active PATCH test has been authorized.
[NOTE] Local-only preparation: no requests were sent.
[NEXT] Validate offline:
       granttrace validate --spec your-openapi.yaml --config config.local.json # POSIX shell
[NEXT] After validation, inspect the local plan:
       granttrace plan --spec your-openapi.yaml --config config.local.json --export-json plan.local.json # POSIX shell
```

Candidate PATCH fields and GET paths in the OpenAPI document are contract
hints. GrantTrace does not infer identities, resource ownership, access policy,
readback consistency or write permission; a passing validation shows none of
these business facts, nor that the target can be restored.

### Two validation scopes

With `--spec`, `validate` checks the configuration together with the selected
OpenAPI specification, and fails when the file cannot be loaded. Without
`--spec`, an `openapi.json` in the current directory is used as before. Only
when no specification is selected and no default file exists does it run a
config-only validation:

```bash
# Spec-aware: the configuration and the specification together
granttrace validate --spec your-openapi.yaml --config config.local.json

# Config-only: in a directory without a default openapi.json
granttrace validate --config config.local.json
```

A spec-aware success says that the configuration and the selected
specification were checked together. A config-only success says that no
operation/specification cross-check was performed, and its next step is only
to validate again with `--spec`, not to scan. Neither sends a request. The
success output keeps the counts of identities, write allowlist, readbacks,
parameter values and BOLA policies; the scope and mode lines only describe
what was checked and the state of the configuration.

The spec-aware check verifies that the allowlist, BOLA, operation-level
parameter values and readback-linked PATCH operations exist in the selected
specification; a misspelled or missing operation is an error. It uses the
authentication header declarations of the specification and checks the
explicit path and query parameter values that take effect against the
supported schema subset: native JSON types, enum, ranges and structural
constraints. Older scalar strings from v2.5.0 remain accepted: integers must
be canonical ASCII decimal text, numbers finite JSON numbers whose request
text does not change when normalized, booleans only the exact `"true"` /
`"false"`; container strings are not parsed, and enum and ranges are checked
after normalization (see [parameter values](configuration.md#parameter-values-and-encoding)).
Identity and operation-level parameters keep their real override order;
generated values and runtime readback parameters must still pass the
pre-request checks. This is not a complete OpenAPI / JSON Schema validator.

An independent GET readback can come from a dedicated endpoint outside the
specification. When the selected specification does not declare it, a
warning asks you to confirm the path and parameters by hand; it is not refused
for being undeclared. Declared readback parameters and explicitly configured
readback parameter metadata take part in the supported schema checks; an
offline check still cannot show that the endpoint exists, is independent, is
consistent or can restore state.

```text
[OK] Offline configuration validation passed.
[SCOPE] Configuration + selected OpenAPI specification were checked together: your-openapi.yaml

[OK] Configuration-only validation passed.
[NOTE] No OpenAPI specification was selected; operation/spec cross-checking was not performed.
```

With an empty `write_allowlist`, the mode line recommends a read-only first
setup. With entries, it shows the allowlist and readback counts and says that
active PATCH configuration stays inactive until a real scan adds
`--allow-write-tests` separately. An offline check does not show resource
ownership, the intended authorization policy, legitimate test permission,
production readback consistency or a safe real rollback.

Warnings are listed one by one; without errors the exit code is 0 even with
warnings, and the number of warnings is shown. A failure shows the `Path`,
`Reason`, `Expected`, `Actual` and `Tip` of each problem, then the error and
warning counts; the next step only suggests fixing and validating again, not
scanning.

### Local plan and first real scan

```bash
granttrace plan --spec your-openapi.yaml --config config.local.json --export-json plan.local.json
```

`plan` builds the plan JSON from the local specification and configuration
and sends **0 requests**: no DNS or connection probe, login, credential
refresh, GET or PATCH. Its stderr summary is computed from `operations`:

```text
[PLAN] Local-only dry run complete.
[PLAN] Requests sent: 0 (no GET, PATCH, login, DNS or connectivity probe).
[PLAN] Operations: 5
[PLAN] BOLA checks: 3
[PLAN] Mass Assignment checks: 2
[PLAN] Write-enabled operations in this plan: 0
[MODE] Read-only plan: no active PATCH testing is enabled.
```

When an allowlist and `--allow-write-tests` are both present and a plan entry
has `writes_enabled: true`, stderr shows `[CAUTION]`: the plan itself still
sends 0 requests, but that PATCH would be eligible for active testing in a
real scan. Keep reviewing the dedicated disposable resource, the independent
GET readback, `field_map`, consistency and restore expectations; the plan does
not show that the runtime conditions are met.

Whatever the allowlist and write options, the next step recommended is a
read-only first real scan:

```bash
granttrace scan --spec your-openapi.yaml --target https://authorized-test.example \
  --config config.local.json --export-json result.local.json
```

The console shows `<AUTHORIZED_TARGET_URL>` so that you fill in the
authorized target yourself; it never guesses an address from the
configuration. A real scan sends read requests; the write mode remains a
separate, later decision.

### Output and automation compatibility

NEXT / NOTE / SAFETY / CAUTION / PLAN guidance, `validate` warnings and the
banner of `plan` go to **stderr**, so the **stdout** of `granttrace plan` is
pure JSON (add `--quiet` to hide the banner, or `--export-json` to write a
file). The plan JSON has a top-level `read_authorization` (and
`target_path_authorization` when a target path is authorized); every operation
has `risk_class` and `authorization_source`.

| Result | Exit code |
|---|---|
| Configuration checks passed, including with warnings only | `0` |
| Configuration checks failed | `2` |
| Plan generated | `0` |
| Invalid command line usage, or a missing required option | `2` |
| `scan` without `--target` | `2` |

A success exit code only means that the offline check or plan generation
finished. Scan automation can combine `--fail-on-error`, `--fail-on-vuln`,
`--fail-on-suspicious` and `--min-coverage`, with unchanged meanings.

Guidance shows only counts, states, fixed messages and file paths, never
tokens, cookies, API keys, custom authentication values, resource IDs,
payloads or raw readback objects. NEXT commands are for display: POSIX output
uses `shlex.join`; Windows output uses the **PowerShell 7** `&` call operator
with single-quoted literals, doubling ASCII single quotes and smart single
quotes, never cmd.exe syntax. The `# POSIX shell` / `# PowerShell 7` at the end
of each command is a shell comment naming the terminal it is for. Windows
output, for example:

```powershell
& 'granttrace' 'validate' '--spec' 'API specs/中文.yaml' '--config' 'config.local.json' # PowerShell 7
```

Paths are still redacted and control characters escaped, so a file name
cannot forge log lines. A NEXT command replaces an argument with control
characters by `<PATH_WITH_CONTROL_CHARACTERS>`, and a path containing a
fragment recognized as a credential by `<PATH_REQUIRING_MANUAL_INPUT>`. Fill in
these placeholders and `<AUTHORIZED_TARGET_URL>` by hand, according to the real
location and the authorized scope; they are not real paths or targets.

## Comparing two scans (granttrace diff)

```bash
granttrace diff baseline.json current.json --export-json comparison.json
```

`diff` reads two scan reports produced by `--export-json` or `granttrace demo`
(`report_schema_version` 2) offline and sends no network request. Confirmed
findings are matched by a stable finding ID and fall into four states:

| State | Meaning |
|---|---|
| `new` | CONFIRMED now; the same check and subject were SECURE / PUBLIC / AUTHORIZED in the baseline (the baseline showed no vulnerability, the current scan confirms one) |
| `persisting` | CONFIRMED in both reports |
| `resolved` | CONFIRMED in the baseline; the same check and subject are now SECURE / PUBLIC / AUTHORIZED |
| `not_comparable` | None of the above can be concluded; a reason code says why |

**The core rule:** `new`, `persisting` or `resolved` is given only when the
two reports are shown to target the same deployment with the same test
identities, and the operation's specification, policy and resources did not
change. Whatever cannot be shown must either be declared explicitly as an
assumption with a command-line option, item by item, or the result is
`not_comparable`; each assumption covers only what it names. `resolved` means
"no longer reproduced with the same configuration", not "shown to be fixed".

SKIPPED, INCONCLUSIVE, ERROR, SUSPICIOUS or missing results **never count as
resolved**. When one finding has several records, one CONFIRMED record makes
it CONFIRMED, and one record that is not conclusive keeps it from counting as
resolved. A conclusion also needs requests that were actually sent: the
record's `requests_attempted` must be at least 1, the same rule the scanner
uses for conclusive coverage. When the count is 0, not an integer, or missing
in a report from 2.5.3 or later, the record supports no conclusion (reason
code `baseline_unverified` / `current_unverified`), but a CONFIRMED record is
still listed. Versions 2.5.2 and earlier did not record request counts, so a
missing count in their reports is not held against them. Details such as the
request URL may be missing; field policies (BOPLA), for example, remove the
URLs of every record in the report. A confirmed finding on an operation or
check that the baseline never ran is a **first observation**, not a proven
regression, and is not counted as `new`; the JSON's
`summary.current_confirmed_not_comparable` counts confirmed findings without
comparable baseline evidence, so they are not overlooked.

A finding ID is `gtf_` followed by 16 hexadecimal digits, computed from the
check type, the operation template (such as `GET /api/users/{id}`) and the
subject (a BOPLA field rule and identity, an RBAC role, a mass-assignment
field). It does not depend on the target address, port, time, concrete
resource values or request identifiers. The ID only matches findings; whether
they are comparable is decided separately.

### Making two scans verifiable

Set the same comparison key for both scans, and give the owner, the visitor
and every role in `identities` an account `id`:

```bash
export GRANTTRACE_COMPARISON_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
```

The key needs at least 32 characters and cannot be a simple repeated pattern.
Keep it like a password, and never put it in a configuration file or a
report. An unacceptable key stops the scan with exit code `2` before any
request, and the error does not echo the key.

With a key, the JSON report gains `comparison_context`, which holds only keyed
fingerprints (HMAC-SHA256 with a PBKDF2-derived key, truncated to 16
hexadecimal digits) and a `key_id` that shows whether two reports used the same
key:

| Fingerprint | Covers |
|---|---|
| `target` | Scheme, host, port, base path |
| `identities` | Each identity's (anonymous and roles included) `id`, `role`, `parameters`, header names and non-credential values, `auth_header_names`, role bodies |
| `credentials` | One fingerprint over every credential (tokens, identity header values, configured values containing known credentials) |
| `operations` | Each operation's definition in the OpenAPI specification (parameters, security requirements, request body, security schemes), its `bola` / `bopla` / `readbacks` policies and write allowlist, and `parameter_values` |

`diff` compares fingerprints only and needs no key. Without the key, nobody can
recover short IDs, resource values or target addresses by enumeration, and a
BOPLA report does not write the target address because of it. `key_id` does not
reveal the key, but shows that two reports used the same key. The key's
strength is up to you: the derivation makes each guess about 200,000 times more
expensive, which still does not stop an offline dictionary attack on a weak
password, so use a randomly generated key. Token, cookie and header values are
never written: the identity fingerprint masks credentials before hashing, so a
rotated credential does not count as "another identity". Credentials go only
into the combined `credentials` fingerprint, a single digest of all of them,
which cannot be used to check a guess about one credential unless the guesser
also holds the comparison key and knows every other credential; keep the
comparison key as carefully as the credentials. A value not recognized as a
credential (for example in a parameter whose name does not look like one) is
not masked and is fingerprinted with its configuration entry.

### Not comparable by default, and explicit assumptions

| Situation | Reason code | What to do |
|---|---|---|
| The target's scheme, host, **port** or base path differs | `target_changed` | Add `--assume-same-target` once you have confirmed it is the same deployment |
| The target cannot be identified (for example a BOPLA report hid it and there is no key) | `target_unknown` | Set a key, or add `--assume-same-target` |
| No key, different keys, identities without `id`, or changed credentials | `identities_unverified` | Set a key and fill in `id`; add `--assume-same-identities` once you have confirmed the accounts are the same |
| No key or different keys, so specification, policy and resource parameters cannot be checked | `configuration_unverified` | Set a key; add `--assume-same-configuration` once you have confirmed that both scans used the same OpenAPI specification and the same configuration (`bola` / `bopla` / `readbacks`, write allowlist, `parameter_values`) |
| Declared identity content changed (`id`, `role`, parameters, non-credential headers, roles added or removed) | `identities_changed` | Cannot be overridden |
| A result record that may be a confirmed finding cannot be read | `unreadable_results` | Cannot be overridden |

The port is part of the target by default: different ports of one host can be
different services. Only an omitted default port equals the explicit one
(`http://host` is `http://host:80`). A local service that uses a new port each
time it starts (such as `granttrace demo`) needs `--assume-same-target`.

When credentials change, "rotated credentials of the same account" and
"credentials of another account" cannot be told apart from outside, so the
reports are not comparable by default; if you only rotated credentials,
declare it with `--assume-same-identities`.

The same accounts do not mean the same configuration. Without a context that
can be checked, `--assume-same-identities` only says that the accounts are the
same, not that the OpenAPI specification and the configuration are: one more
header with a default value in the specification, or one more header in
`parameter_values`, can make the same vulnerability look SECURE in the second
scan while the request path in the evidence is identical. That case therefore
needs `--assume-same-configuration` as well. Reports from 2.7.1 and earlier
have no `comparison_context` and need both declarations too (plus
`--assume-same-target` when the port changed).

The three assumption options must be spelled out in full. Each lifts only its
own condition and never overrides a detected change (including changes of the
request path and decision basis visible in the evidence). Used assumptions are
recorded as `same_target`, `same_identities` and `same_configuration` in
`comparability.assumptions`; every conclusion that depends on one carries an
`assumptions` field, the console marks it `[assumed: ...]`, and the comparison
as a whole is never marked fully comparable. Use them only when you really
know.

`comparability.notes` may also contain: `comparison_keys_differ` (the reports
used different keys, so fingerprints were not used), `comparison_context_invalid`
(the context is malformed, truncated or of an unsupported version, and was not
used), `unreadable_results_ignored` (records that could not be read, but cannot
be confirmed findings, were ignored), `read_authorization_missing` (an older or
input report has no `read_authorization` record, so the effective read
authorization of each operation cannot be checked from report evidence) and
`read_authorization_invalid` (`read_authorization` is malformed and was not
used).

### Changes that affect one operation

| Reason code | Meaning |
|---|---|
| `spec_changed` | The operation's definition or security schemes in the OpenAPI specification changed |
| `policy_changed` | The operation's `bola`, `bopla` or `readbacks` configuration, write allowlist or effective read authorization (a release or authorization source changed by `read_authorizations` / `--authorize-unverified-reads`) changed, or the evidence shows a different decision basis (authentication required, public, expected access) |
| `resources_changed` | The operation's `parameter_values` changed, or the request path or query parameters in the evidence differ |
| `scope_unknown` | Without a key, the report has no request path that could confirm the scope; or a redacted request path (redaction markers on both sides with different text between them) or query parameters truncated at the evidence limit cannot show that the resource is the same, in which case it is not comparable even with a key |
| `context_incomplete` | `comparison_context` has no fingerprint for the operation; or the scan generated values that change with every run (random UUIDs, the current date or time) for parameters without configured values, so the two requests cannot be shown to be the same. To compare, fix those values in `parameter_values` |

Even with equal fingerprints, the request paths and decision basis in the
evidence are still compared. Such changes are recorded in
`comparability.operation_changes` and affect only that operation's
conclusions.

### Reason codes for single results

| Reason code | Meaning |
|---|---|
| `baseline_unverified` / `current_unverified` | One side's result is SKIPPED, INCONCLUSIVE, ERROR, SUSPICIOUS or an unknown verdict, or a conclusive verdict is not backed by a request actually sent |
| `not_checked_in_baseline` | The operation exists in the baseline, but this check or subject had no result then |
| `operation_not_in_baseline` | The operation does not exist in the baseline; this is a first observation |
| `missing_in_current` / `operation_not_in_current` | The current report has no such check, subject or operation |
| `subject_unknown` | A CONFIRMED record has no readable subject (field, rule, identity or role) and cannot be matched with any record |

### What fully_comparable means and what it cannot show

`comparability.fully_comparable` is `true` only when all of the following
hold: both reports have a context with the same key; the target, the declared
identities and the credential fingerprint did not change, and every identity
has an account `id`; no operation's specification, policy or resources
changed; the same tool version produced both reports; every result record can
be read; and no assumption was used.

Equal fingerprints mean that **the declared configuration did not change**,
not that the reports are trustworthy or that a vulnerability is gone. Every
comparison lists, in `comparability.not_verified`, the two things the tool
cannot verify:

- `report_integrity`: reports are not signed. Anyone who can modify a report
  file can change verdicts or copy another report's `comparison_context`.
  `diff` only ensures that a malformed or truncated context is not used.
- `server_side_test_data`: the test accounts' server-side data and permissions
  may have changed between the scans (for example, the visitor was removed
  from an organization). Then "no longer reproduced" does not mean other
  accounts are unaffected.

Coverage is reported separately and does not change finding states: the JSON
`coverage` gives both reports' coverage statistics, `conclusive_lost` (checks
conclusive in the baseline but not now) and `conclusive_gained`, and a coverage
decrease is flagged separately.

### Input and output

`diff` prints a console summary and, optionally, JSON
(`comparison_schema_version` 1). They contain only finding IDs, checks,
operation templates, subjects, verdicts and reason codes; evidence, responses,
URLs, credentials and explanatory text from the reports are not copied, and
the tool version and generation time are printed only when well formed. The
JSON file is ASCII only; text from the reports is printed to the console as
printable ASCII, everything else escaped, so report content cannot forge
console output. CI runners execute workflow command markers in logs, so in the
console output `##[` is written as `##\u005b` and the first colon of a leading
`::` as `\u003a`; this is the only compatibility exception, it affects only
text containing those markers, and the JSON keeps the original value (see
[the CI security gate](ci-gate.md#github-actions)).

Without gate options, a finished comparison exits with code `0`, whether or
not there are new or non-comparable findings. To make CI fail on new findings,
a coverage decrease or a comparison that cannot be verified, use
`--fail-on-new`, `--fail-on-coverage-decrease` and `--fail-on-not-comparable`
(exit code `1` for a regression, `3` when the comparison cannot be verified);
see [the CI security gate](ci-gate.md). The exit code is `2` when an input is
not valid JSON, has duplicate object keys, is a plan or SARIF, has a schema
other than 2 or exceeds 64 MiB, or when `--export-json` points to an input file
(symbolic and hard links included). Two reports close to 64 MiB need about
1 GB of memory.

## SARIF 2.1.0

After a scan you can write HTML, JSON and SARIF together:

```bash
granttrace scan --spec openapi.json --config config.local.json --target https://authorized-test.example \
  --export-json result.local.json --export-sarif granttrace.sarif -o report.html
```

- Only results that are exactly `CONFIRMED` go into SARIF; SECURE, PUBLIC,
  AUTHORIZED, SKIPPED, SUSPICIOUS, INCONCLUSIVE and ERROR produce no
  vulnerability result and their verdicts are unchanged.
- Five rules cover seven check types: `BOLA` maps to `GT-BOLA-001` /
  `CWE-639`, `MASS_ASSIGNMENT` to `GT-MASS-001` / `CWE-915`, `BROKEN_AUTH` to
  `GT-AUTH-001` / `CWE-306`, `BFLA` and `RBAC` to `GT-BFLA-001` / `CWE-285`,
  and `BOPLA` and `BOPLA_EXPOSURE` to `GT-BOPLA-001` / `CWE-200`. Every
  confirmed finding has SARIF level `error`; rules carry `helpUri`,
  `defaultConfiguration` and `properties["security-severity"]`, and every
  result a stable, secret-free `partialFingerprints["granttraceFindingKey/v1"]`.
  Without confirmed findings, a valid `results=[]` is still written.
- Known credentials are always cleaned with the existing redaction, whatever
  `--include-sensitive-evidence` says. Only fixed rule information, API
  endpoints that can be expressed safely and the HTTP(S) target origin are
  kept; raw responses, headers, request payloads and arbitrary evidence are
  not copied. Dynamic fields that cannot be shown to be safe are left out.
- Canonical OpenAPI operation keys are checked with
  `granttrace.models.parse_operation_key`, then known credentials are redacted.
  Legitimate routes such as `GET /users/{id}`, `GET /sessions/{id}`,
  `POST /api/token/introspect` and `GET /api/credentials/{id}` are kept; local
  paths or credentials are never guessed from route names, and invalid
  operation keys (with a query or fragment) are not exported.
- The current working directory is the artifact workspace. When the real
  OpenAPI specification resolves to a path inside the workspace, a CONFIRMED
  result gains `locations[].physicalLocation.artifactLocation.uri`, such as
  `openapi.yaml` or `specs/api.yaml`. The URI is relative and percent-encoded
  where needed; no fake `startLine` / `startColumn` is added, and an API
  endpoint is never treated as a source file. A symbolic link that points
  outside the workspace exports no location either.
- In GitHub Actions, run GrantTrace from the root of the checked-out
  repository and upload the result with `github/codeql-action/upload-sarif`;
  the specification should be a file committed to the repository.
  [GitHub code scanning](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)
  can use the artifact location to link the real specification. A
  specification outside the workspace, missing or not safely expressible gets
  no location, so no absolute local path leaks; such a result stays in the
  SARIF file but cannot be shown as a code scanning alert.
- `plan`, `init` and `validate` cannot export SARIF; the legacy
  `--dry-run --export-sarif` exits with code 2, writes no SARIF and sends
  nothing.
- The SARIF output path cannot be empty, blank or contain control characters
  such as NUL; these exit with code 2 before the auditor is created or any
  request is sent. It also cannot coincide with the HTML or JSON output or the
  specification or configuration input. Missing parent directories are
  created; a write failure exits with code 2 without a traceback or success
  message, and finished HTML / JSON output is kept.

## cURL reproduction template

Confirmed finding cards in the HTML report offer a **cURL Reproduction
Template** (in Chinese with `--report-lang zh-CN`), for explicitly authorized
test environments only:

- It is generated for `CONFIRMED` findings that can be expressed safely:
  `BOLA` (including read-only query POST), `BROKEN_AUTH` (anonymous request
  without authentication headers), `BFLA`, `RBAC`, `BOPLA` / `BOPLA_EXPOSURE`
  and `MASS_ASSIGNMENT` (`PATCH`). Ordinary endpoint rows and other verdicts
  get no button. The template uses the real test URL and the canonical
  operation, and never guesses resource IDs or request parameters.
- Authentication headers keep the shape of the lower-privileged subject's
  valid headers and are all replaced by placeholders: Visitor checks use
  `<VISITOR_TOKEN>`, `<VISITOR_X_API_KEY>`, `<VISITOR_COOKIE>` and so on; the
  `RBAC` role matrix uses placeholders such as `<ROLE_<NAME>_TOKEN>` named
  after the real role (without the role's header metadata the template is
  left out rather than filled with the Visitor's); `BROKEN_AUTH` carries no
  authentication header. Credential values never reach the report layer, and
  `--include-sensitive-evidence` cannot lift that boundary.
- PATCH uses only the re-redacted confirmed injected fields and the real
  request Content-Type, keeping `application/merge-patch+json`. The template
  never copies snapshots, rollback payloads, restore data or responses; nested
  or array fields that cannot be expressed reliably, and missing or unsafe
  metadata, leave the template out.
- URL credentials, query values, fragments and known secrets are handled by
  the existing rules; when a value is partly redacted, a note asks you to fill
  in the test value. Templates target a POSIX shell, quote arguments for the
  shell and turn off cURL URL globbing; they are not meant to be pasted into
  PowerShell.
- The command is stored as escaped HTML text in a `<pre>` and the button reads
  it through `textContent`. The browser Clipboard API is used first; where it
  is unavailable or fails (such as `file://`), a temporary textarea is tried.
  On failure the report says that copying failed and asks you to select the
  text; search and filters keep working, and without JavaScript the template
  can still be selected by hand.
- Before reproducing an active PATCH, save the original state yourself and
  prepare an independent readback, restore and restore check; a single cURL
  template does not run GrantTrace's complete restore flow.

## Report privacy and --include-sensitive-evidence

By default the HTML and JSON reports keep minimized, redacted evidence: a
response body that is not JSON is replaced by a digest, URL query values by
`[REDACTED]`, fields with sensitive names and common patterns (e-mail
addresses, phone numbers, JWTs, `Bearer` and `Basic` values, `password=`
assignments, also directly next to Chinese or other non-ASCII text) are
redacted, and every known secret value is removed.

`--include-sensitive-evidence` (`scan` only, off by default) keeps that
evidence for an investigation: complete response bodies, non-JSON ones
included, sensitive-looking fields, personal data and URL query values.

It does not keep the credentials GrantTrace itself sends. With or without the
option, the HTML, JSON and SARIF reports, the console and the outputs of
`granttrace diff` leave them out, in the echo forms described here and within
the limits below:

- every identity's and role's `token` (Bearer, Basic, Token or another scheme,
  with or without the scheme word; see the limits for short values after
  another scheme word);
- authentication headers: names that look like a credential, headers declared
  by an `apiKey` `in: header` security scheme or listed in
  `auth_header_names`, and every role header;
- session cookies: the `Cookie` header and each cookie in it (see the limits
  for short values), and `apiKey` `in: cookie` parameters;
- configured parameter and body values whose names identify a credential
  (such as `api_token`, `client_secret` or `password`), also when they are
  sent in a request URL;
- values read from `${NAME}` environment references in these places.

A server can echo a credential in another shape. Echoes that are URL- or
form-encoded (whichever characters the encoder escapes, with upper- or
lower-case hex digits, up to three times over), JSON-escaped or base64-encoded
(standard or URL-safe, with or without padding), what a percent-encoded cookie
decodes to (Express sends a session as `s%3A...`), the decoded `user:password`
of an HTTP Basic credential and its password, values nested anywhere in a JSON
body (also when they are written with `\uXXXX` or `\/` escapes), a JSON number
equal to a numeric credential, and credentials inside text bodies and URLs are
replaced by `[REDACTED]`; the rest of the response is kept. The SHA-256
recorded with each response (`sha256`) and the digest that stands in for an
omitted body are taken after these values are replaced; when a JSON response
spells one with escapes, the digest is that of its redacted, canonical JSON
form. A report therefore holds no digest of a credential, nor of a response
that contains one in these forms; a response without them keeps the digest of
the bytes received. The report writer checks every result, finding and role
matrix entry once more before it writes a report.

Limits:

- Base64 forms, the parts of an HTTP Basic credential and what a
  percent-encoded credential decodes to are matched from 8 characters on; a
  credential as configured is matched whatever its length.
- The value of one cookie of a `Cookie` header is matched on its own from 8
  characters on, or from 4 when the cookie's name identifies a credential
  (such as `session` or `token`). A shorter one, usually a setting such as
  `lang=en`, is matched only within the complete header, unless the
  specification declares that cookie as a credential.
- The value of a token after a scheme word other than `Bearer`, `Basic` and
  `Token` (such as `ApiKey` or `DPoP`) is matched on its own from 8 characters
  on; a shorter one is matched only together with its scheme word.
- The report's own field names, and the operation names in it, are changed
  only by values of 8 characters or more, so that a test account called
  `owner` does not rename the evidence of the Owner. In the path of an
  operation, a shorter value is replaced where it makes up a complete segment.
- `\uXXXX` and `\/` escapes are decoded only where a body is parsed as JSON.
  Other text (a JavaScript or HTML body, or JSON inside a JSON string) is
  matched as it is written.
- A credential that the server transforms (hashes, encrypts, truncates, or
  encodes inside a larger base64 or compressed block) is not recognised.
- A configured value that GrantTrace cannot recognise as a credential, such as
  a query parameter named `tenant` or `signature`, is business data: it is
  redacted by default and kept with the option.
- Reports are written with the process's default file permissions (for
  example `0644` with umask `022`). With the option, write them to a directory
  that only people allowed to see the target's data can read, keep them out of
  CI artifacts that others can download, and delete them when they are no
  longer needed.
- Reports written with this option by releases before 3.0.0 can contain the
  configured credentials in clear text, and default reports of those releases
  encoded or decoded echoes of them; reports of both kinds can hold digests of
  responses that echoed them (see the [changelog](../CHANGELOG.md)). Delete
  such reports or rotate the credentials they contain.

## Reading the results

The JSON report has `report_schema_version` 2, with the `AUTHORIZED` state and
the evidence of business authorization expectations. Programs that process the
state enumeration must accept that value.

The JSON report of a scan (`--export-json`) and of `granttrace demo` contain a
top-level `read_authorization`. It lists every read operation's `risk_class`
(WRITE, READ, UNKNOWN) and `authorization_source`, and in
`unverified_authorized` every operation released without the policy's own
read evidence (operator authorization, blanket authorization or clearance by
specification metadata), with the number of requests actually attempted;
`target_path_authorization` is added when a target path is authorized. These
are backward-compatible additions and `report_schema_version` stays 2.
`granttrace diff` checks `read_authorization` in both reports (missing or
invalid records are noted in `comparability.notes` as
`read_authorization_missing` / `read_authorization_invalid`, and a change of
an operation's effective read authorization is `policy_changed`). The HTML
report lists such operations only when there are any.

- `CONFIRMED`: the evidence meets the confirmation conditions.
- `SECURE`: this read check received a trusted denial, or no configured write
  field persisted according to a strongly consistent readback; this is no
  guarantee that the whole system is secure.
- `PUBLIC`: explicitly declared public, no authentication required, and the
  complete JSON data is the same for all three identities.
- `AUTHORIZED`: the identity was granted access to the selected resource as
  the explicit business authorization expectation says; the result applies
  only to this configuration.
- `SUSPICIOUS`: something unusual was observed, but not enough to confirm a
  vulnerability.
- `INCONCLUSIVE`: a valid resource, readback, credential or other necessary
  evidence is missing.
- `SKIPPED`: the check did not run in this mode.
- `ERROR`: a network, server, configuration, rollback or program error.

"No confirmed vulnerability" does not mean that the target is secure. Read the
attempted coverage, conclusive coverage, errors and inconclusive results
together.

Attempted coverage counts distinct method/path endpoints with at least one
HTTP request attempted; checks stopped before a request and configuration
failures are not counted, network failures are. Conclusive coverage counts
only distinct endpoints that were attempted and received CONFIRMED, SECURE,
PUBLIC or AUTHORIZED. Both use every endpoint of the specification as the
denominator, and restore results do not increase coverage. The
[hardening notes](authorization-audit-hardening.md) record the compatibility
and safety boundaries.

## Configuration and migration notes

These notes were added from 2.2 on and apply to the current version.

Check the scope with a read-only run or a local plan first:

```bash
granttrace plan --spec openapi.json --config config.json --export-json plan.json
```

- An explicit `--write-endpoint` on the command line **replaces** the
  configured allowlist and can select operations outside it; the configured
  list is neither an upper bound for the command line nor merged with it.
  Every selected PATCH still needs an independent readback mapping, manual
  review and a plan review; operation paths are case sensitive. Exit code 0
  from a plan only means that the local plan was generated, not that a scan
  passed.
- CI can combine `--fail-on-error --fail-on-vuln --fail-on-suspicious
  --min-coverage 80`; set the threshold for the scope you expect. The error
  gate returns 2 and wins over the vulnerability gate's 1. An empty
  specification or one whose checks are all unsupported cannot pass the error
  gate.
- Identities are compared by the authentication headers actually sent, with
  header names compared case-insensitively; a token overrides Authorization.
  Trace headers are not authentication. Declare custom authentication headers
  with `auth_header_names: ["X-Session"]` or a header API key security scheme
  in the specification.
- `consistency: "strong"` is the operator's agreement about the readback
  endpoint, not a property the tool proves; set it only after confirming that
  the readback bypasses caches and reflects committed state. Without it, an
  unobserved change is INCONCLUSIVE; do not declare it just to pass CI.
- `baseline_payload` only selects extra fields; their business values come
  from the snapshot read before the write, and the generator's example values
  are no longer sent. A field that cannot be snapshotted is not written.
- Nested fields such as `members[0].role` are supported. The complete
  `members` container is sent and restored; when the readback wrapper differs,
  map the request root field with `snapshot_path: "data"` or
  `snapshot_field_map: {"members": "data.team"}`.
- Restore verification compares the **complete readback document** by
  default, so derived permission changes outside the request fields are
  noticed. Timestamps known to have no security impact can be ignored with
  `ignore_readback_paths: ["updatedAt"]`; ignoring any field or container
  that is actually written is refused. Do not ignore permissions, derived
  permissions or business state; a change that cannot be restored stops all
  writes and asks for manual handling.
- A public operation needs an explicit `security: []`, or
  `expected_public: true` in the bola policy; neither overrides an
  authentication requirement declared in the specification. A 403 body with
  business data, denial words in an older log, and private additions beyond
  an anonymous public projection are never taken as secure.
- RFC 9457 (RFC 7807) Problem Details 401/403 responses
  (`application/problem+json`, the connexion default and an option in ASP.NET
  Core and Spring) count as a clean denial when they contain only `type`,
  `title`, `status`, `detail` and a trace ID; `status` is 401 or 403; `type` is
  `about:blank` or an HTTP RFC status link; and `title` and `detail` are
  denial statements. Other extension members, a custom type URI or explanatory
  text keep the result suspicious. A denial with `instance` (Spring adds the
  request path by default) is suspicious too, because the check does not know
  the request path and cannot tell whether it points to this request's
  resource or another user's.
- An arbitrary `*_id` is not taken as evidence of resource ownership by
  default. Configure
  `{"bola": {"GET /records/{id}": {"resource_id_paths": ["data.id"]}}}` only
  after confirming the business meaning; `items[].id` is supported, and known
  request echo, metadata and trace paths are always excluded.
- OpenAPI 3.1 schema `$ref` siblings are resolved by source and combined as
  an intersection of constraints; structural siblings in 3.0 / Swagger are
  refused, so rewrite them as `allOf`. A missing reference is no longer
  silently turned into an empty schema, and since 3.0 a path item whose `$ref`
  is circular or does not lead to an object is an error instead of being left
  out.
- Privileged `readOnly` fields are still attack candidates, but ordinary
  baselines do not contain `readOnly` fields. The generator validates samples
  recursively; a complex schema that cannot be synthesized fails explicitly
  instead of "proving" security with an invalid sample.
- Non-JSON, damaged or truncated bodies are left out by default and only a
  summary is kept; URL query values, error text, camelCase secrets and known
  credentials are cleaned as well. Arbitrary business free text cannot be
  guaranteed to be fully redacted, so reports remain sensitive material.
- GrantTrace is not a database transaction: a killed process, concurrent
  business changes, late asynchronous jobs, notifications, emails, audit logs
  and state the readback does not expose cannot be undone in general. Use
  dedicated, disposable and isolated test resources.

## Upgrading from 2.x to 3.0

| 2.x | 3.0 |
|---|---|
| `granttrace --spec S --init-config C` | `granttrace init --spec S C` |
| `granttrace --spec S --config C --validate-config` | `granttrace validate --spec S --config C` |
| `granttrace --spec S --config C --dry-run` | `granttrace plan --spec S --config C` |
| `granttrace --spec S --config C --target URL` | `granttrace scan --spec S --config C --target URL` |
| A scan without `--target` used `http://127.0.0.1:8080` | `--target` is required; without it the run stops with exit code 2 |
| `import core.auditor`, `import api_sentinel` | `import granttrace` (`granttrace.GrantTraceAuditor`, `granttrace.ConfigValidator`, `granttrace.main`); modules live under `granttrace.*` |
| `python mock_server/server.py` | `python -m granttrace.mock_server`, with `examples/mock-server/openapi.json` and `config.json` |
| Credentials written in the configuration | Still supported; `${NAME}` references under `identities` read them from the environment |
| A repeated key in the configuration or the specification: the last value counted, the others were ignored | An error with the line and column; nothing is sent |
| A specification file without an `openapi` or `swagger` field was read as one without operations | An error; nothing is sent |
| Python 3.9 | Python 3.10 or newer |

The 2.x flags keep working, except that a scan now needs `--target`. See the
[changelog](../CHANGELOG.md) for the complete list.
