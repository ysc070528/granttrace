# GrantTrace

[![CI](https://github.com/ysc070528/granttrace/actions/workflows/test.yml/badge.svg)](https://github.com/ysc070528/granttrace/actions/workflows/test.yml)
[![PyPI](https://img.shields.io/pypi/v/granttrace.svg)](https://pypi.org/project/granttrace/)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue)](https://pypi.org/project/granttrace/)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/ysc070528/granttrace/blob/main/LICENSE)

**English** | [简体中文](https://github.com/ysc070528/granttrace/blob/v2.8.2/README.zh-CN.md)

**Evidence-driven, read-only authorization testing for OpenAPI APIs.**

GrantTrace reads your OpenAPI specification, requests the same resources as an
**Owner**, a **Visitor** and an **Anonymous** identity, and compares what each
of them gets back. It reports BOLA / IDOR and related authorization flaws only
when the responses prove them and plans every request offline first. Against
your API it sends GET and eligible HEAD requests, plus query-style POSTs only
where you declare them read-only; it never sends PATCH, PUT or DELETE.

<img src="https://raw.githubusercontent.com/ysc070528/granttrace/v2.8.2/docs/assets/report-preview.png" alt="GrantTrace HTML report: summary, coverage and per-endpoint results" width="900">

```bash
python -m pip install granttrace
granttrace demo     # a disposable local API; no configuration or credentials needed
```

The demo starts a throwaway API on `127.0.0.1` with fictional data, finds the
BOLA and the mass assignment flaw planted in it, restores its data, stops, and
writes an HTML and a JSON report. These are the demo's own test flaws, not
results from a real API. A [sample report](https://github.com/ysc070528/granttrace/blob/v2.8.2/examples/sample_report.html)
from the demo is in the repository; GitHub shows its HTML source, so download
the raw file and open it in a browser.

## Why GrantTrace

- **Evidence, not status codes.** A BOLA finding is `CONFIRMED` only when the
  Owner's own request returns a valid response, the Anonymous request is
  explicitly denied, and the Visitor's response contains concrete values or
  identifiers from the Owner's resource. Weaker signals are reported as
  `SUSPICIOUS` or `INCONCLUSIVE`, never as vulnerabilities.
- **Safe by default.** Scans are read-only. A GET or HEAD is sent only when the
  operation's operationId carries read evidence (leading with a read verb, or
  pairing an action homograph with an object it reads); a summary never turns an
  UNKNOWN operation into a read — it vetoes when it names a write, and when the
  operationId leads with a read verb it can disambiguate a clearable path
  homograph (`specification_metadata_clearance`). Operations naming a side
  effect or lacking read evidence (`UNKNOWN`) are skipped until explicitly
  authorized (`read_authorizations`, or `--authorize-unverified-reads` for GET
  and HEAD); no authorization releases a path, query, body or method-override
  signal, and writes against external targets are refused.
- **Read-only POST, only when you vouch for it.** A query-style POST (search,
  lookup, query...) is compared across identities only after you declare
  `read_only: true` and give the request body. Its operationId must lead with
  a read action (or you authorize the operation in `read_authorizations`), its
  path, operationId and summary must not name a mutation (including compounds
  such as `getOrCreate` or `findOrInsert`), and the body must not ask for a
  write; otherwise nothing is sent. These checks reduce risk but cannot prove a
  POST has no side effects.
- **Sensitive-field leads.** With `detect_sensitive_exposure`, unmasked
  sensitive-looking Owner fields (phone, salary, credentials...) that reach the
  Visitor are reported as leads. They are confirmed only on top of a confirmed
  object-level finding and never from a field name alone.
- **Role matrix.** Optional `identities.roles` are probed on operations with a
  `required_role`. A lower role is a violation only when it receives the
  privileged baseline's configured protected data, not merely an HTTP 200.
- **Plan before you send.** `--init-config` drafts a configuration and a review
  checklist from the specification, `--validate-config` checks it offline, and
  `--dry-run` shows what would be requested while sending nothing.
- **Reports people can act on.** Each result explains what was compared; each
  confirmed finding comes with remediation, retest steps, a cURL template and
  minimized evidence. The credentials GrantTrace sends are redacted, in the
  forms and within the limits listed under
  [report privacy](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/advanced.md#报告隐私与---include-sensitive-evidence)
  (Chinese); `--include-sensitive-evidence` keeps other sensitive evidence. JSON
  serves automation and SARIF serves code scanning.
- **Honest coverage.** Reports show attempted and conclusive coverage
  separately. No confirmed findings does not mean an API is secure.

## What it checks

| Check | CWE | How it runs | What you configure |
|---|---|---|---|
| BOLA / IDOR | CWE-639 | Read-only, as Owner, Visitor and Anonymous | Two test accounts and a resource each of them owns |
| Broken Authentication | CWE-306 | Read-only, on operations the specification protects | `private_data_paths`: Owner values Anonymous must not see |
| Broken Function Level Authorization | CWE-285 | Read-only | The required role and each identity's role |
| Role matrix (RBAC) | CWE-285 | Read-only, one request per configured role | `identities.roles`, `required_role` and `private_data_paths` |
| BOLA on query-style POST | CWE-639 | Declared `read_only: true` POST with a read action in its name | The request `body` (or `identity_bodies`) |
| Private data in collections | CWE-639 | Read-only, on list endpoints | `private_data_paths` |
| Property-level authorization (BOPLA) | CWE-200 | Read-only | Per-field rules in `bopla`; `detect_sensitive_exposure` adds heuristic leads |
| Mass Assignment | CWE-915 | **Built-in demo only** | – |

Mass assignment testing writes to a resource, so GrantTrace only does it when it
can verify the resource's actual state and restore it. It cannot observe that
state for an external API, so PATCH and PUT checks against your target stop
before any write; the built-in demo, which owns its data, shows the complete
flow with independent readback and verified rollback.

**Not supported yet:** GraphQL and gRPC; OAuth, OIDC or mTLS login flows
(configure tokens or headers yourself); API keys in the query string; POST
other than declared read-only queries; DELETE tests; writes against external APIs.

## Install

- **Isolated CLI install (recommended on Python 3.9+):** `pipx install granttrace` or `uv tool install granttrace`
- **Virtual environment (`pip`):** `python -m pip install granttrace`
- **Windows without Python:** download `GrantTrace-v<version>-Windows-x64.zip`
  from the [latest release](https://github.com/ysc070528/granttrace/releases/latest),
  unzip the whole archive and double-click `Start-Demo.bat`. The program is not
  code-signed yet, so SmartScreen may warn about it; check the download against
  the release's `SHA256SUMS.txt`. See [Windows portable](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/windows-portable.md) (Chinese).

This README describes 2.8.2; the
[changelog](https://github.com/ysc070528/granttrace/blob/v2.8.2/CHANGELOG.md) lists
what each release contains. The `main` branch holds 3.0.

## Audit your own API

Use a test environment you are authorized to test, two test accounts, and
resources each of them owns. Steps 1 to 4 only touch local files. Step 5 needs
the configuration's identities: without them GrantTrace refuses to scan any
target other than a loopback address (`localhost`, `127.0.0.1`, `::1`) and
sends nothing.

```bash
# 1. Draft a configuration and a review checklist from the specification
granttrace --spec openapi.yaml --init-config config.local.json

# 2. Edit config.local.json: test accounts, their resources and expected access;
#    replace every __GRANTTRACE_INPUT__: placeholder, then remove _granttrace_draft

# 3. Validate offline
granttrace --spec openapi.yaml --config config.local.json --validate-config

# 4. Review the plan; a dry run sends no requests
granttrace --spec openapi.yaml --config config.local.json --dry-run --export-json plan.local.json

# 5. Run a read-only scan against an authorized test target
granttrace --spec openapi.yaml --config config.local.json \
  --target https://authorized-test.example --export-json result.local.json
```

A specification cannot say who owns a resource or who may read it: that comes
from you. Shared resources and administrator access can be legitimate; declare
them in the configuration rather than treating them as findings. The
[configuration guide](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/configuration.md) (Chinese)
covers identities, API keys and cookies, policies and the evidence each check
needs.

## Outputs

- **HTML** (`-o report.html`; `granttrace_report.html` by default): summary,
  coverage, one row per check and one card per confirmed finding. Interface text
  defaults to English (`--report-lang zh-CN` renders Simplified Chinese).
- **JSON** (`--export-json`): every result with its evidence, for automation.
- **SARIF 2.1.0** (`--export-sarif`): confirmed findings only, for GitHub code
  scanning. See [SARIF export](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/advanced.md#sarif-导出) (Chinese).
- **Comparison** (`granttrace diff BASELINE.json CURRENT.json`): compares two
  JSON reports offline and lists confirmed findings as new, persisting, resolved
  or not comparable. A skipped or inconclusive result never counts as fixed.
  Findings are only compared when both scans provably used the same target,
  test accounts and configuration (set `GRANTTRACE_COMPARISON_KEY` for both
  scans), or when you state that explicitly. See
  [comparing scans](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/advanced.md#对比两次扫描granttrace-diff) (Chinese).
- **Security gate for CI** (`granttrace diff ... --fail-on-new
  --fail-on-coverage-decrease`): stops a pipeline on new confirmed findings, a
  decrease in conclusive coverage or, optionally, findings that cannot be
  compared. Exit 1 means a regression was found, 3 that the gate could not
  verify; by default, results that are not comparable or rely on assumptions do
  not pass unless `--gate-allow-assumptions` is explicitly supplied (which
  labels the decision as unverified). `--github-actions` adds annotations and a
  step summary. See the
  [CI security gate](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/ci-gate.md).

<img src="https://raw.githubusercontent.com/ysc070528/granttrace/v2.8.2/docs/assets/report-finding.png" alt="A confirmed BOLA finding with remediation, retest steps, a cURL template and redacted evidence" width="700">

HTML reports are generated in English by default; pass `--report-lang zh-CN` for
Simplified Chinese interface labels and remediation guidance.

## Safety

Only test systems you are explicitly authorized to test. GrantTrace sends no
PATCH, PUT or DELETE to your API and refuses writes to external targets, but
static rules cannot prove that a GET, a HEAD, or a POST you declare read-only
has no side effects: the specification's wording is untrusted, and an operation
you authorize is your decision. Review the dry-run plan, including its
`read_authorization` record, before a scan. A target URL whose path names an
action (`https://host/admin/reset/api`) is refused unless you authorize that
exact path with `--allow-action-target-path <path>`. Ambient `HTTP(S)_PROXY`
environment variables are ignored by default unless `--trust-env-proxy` is
passed. Report vulnerabilities in GrantTrace itself privately, as described in
[SECURITY.md](https://github.com/ysc070528/granttrace/blob/main/SECURITY.md).

## Documentation

- [Configuration guide](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/configuration.md) (Chinese)
- [Read-only request policy](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/read-only-request-policy.md)
- [Command line, outputs and SARIF](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/advanced.md) (Chinese)
- [Security regression gate in CI](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/ci-gate.md)
- [Parameter serialization](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/parameter-serialization.md) (Chinese)
- [Property-level checks (BOPLA)](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/bopla-readonly.md) (Chinese)
- [Remote `$ref` resolution](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/remote-references.md)
- [Authorization evidence hardening](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/authorization-audit-hardening.md) (v2.5.2 audit record)
- [Business scenario acceptance](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/business-scenarios.md) (Chinese)
- [Case study: VAmPI](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/case-studies/vampi.md): what a scan of a deliberately vulnerable API found and missed
- [Case study: crAPI](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/case-studies/crapi.md): the same for OWASP's microservice API
- [How GrantTrace compares](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/comparison.md) with Autorize, AuthMatrix, ZAP and Akto
- [Example reports and benchmark helpers](https://github.com/ysc070528/granttrace/blob/v2.8.2/examples/README.md)
- [Windows portable](https://github.com/ysc070528/granttrace/blob/v2.8.2/docs/windows-portable.md) (Chinese)
- [Verification records](https://github.com/ysc070528/granttrace/blob/v2.8.2/VERIFICATION.md)

## Development

```bash
git clone --branch v2.8.2 https://github.com/ysc070528/granttrace.git
cd granttrace
python -m pip install -e ".[dev]" "setuptools>=77" wheel
python -m pytest
```

To scan the bundled mock target, run `python mock_server/server.py` and, in a
second terminal, `granttrace --spec openapi.json --config config.example.json
--target http://127.0.0.1:8080`. [CONTRIBUTING.md](https://github.com/ysc070528/granttrace/blob/main/CONTRIBUTING.md)
lists the checks CI runs. Contributors follow the
[Code of Conduct](https://github.com/ysc070528/granttrace/blob/main/CODE_OF_CONDUCT.md).

## License

[Apache License 2.0](https://github.com/ysc070528/granttrace/blob/main/LICENSE)
