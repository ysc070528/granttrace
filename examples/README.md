# Example reports

[中文](README.zh-CN.md) · [Back to the README](../README.md)

`sample_report.html` and `sample_result.json` are the reports of one run of the
built-in demo, `granttrace demo`. The demo starts a disposable loopback server
with fictional data, compares Owner, Visitor and Anonymous access, and runs its
PATCH checks against data it owns, so it can verify persistence and rollback
independently. The fixture intentionally contains one BOLA issue and one
mass-assignment issue.

Regenerate both files with:

```bash
python scripts/verify_examples.py --update-examples
```

The script first verifies the read-only and active JSON/YAML CLI scans of the
bundled mock, then copies the reports of a fresh demo run here.
`tests/test_committed_examples.py` fails when the committed reports no longer
match a fresh demo run.

These reports were regenerated from the built-in demo for 3.0.0 and declare
version 3.0.0; see [CHANGELOG.md](../CHANGELOG.md) for the changes since 2.8.1.
They were made without `GRANTTRACE_COMPARISON_KEY`, so the JSON report has no
`comparison_context`.
The demo's results are recorded in completion order, which can differ between
runs. The JSON records
the UTC generation time; the demo chose the loopback port for that run, so the
target is not a fixed address.

Expected aggregate result:

- 5 operations checked: 3 BOLA and 2 mass-assignment checks
- 2 confirmed fixture vulnerabilities: BOLA on `GET /api/users/{user_id}/profile`
  and mass assignment of `role` on `PATCH /api/users/{user_id}/settings`
- 1 public and 2 secure results; no suspicious, inconclusive, skipped or error results
- 100% conclusive coverage
- 21 HTTP requests, GET and PATCH only; rollback verified and the demo database fully restored

A CLI scan of the same mock with `--allow-write-tests` gives a different result.
GrantTrace cannot observe the authoritative state of an external target, so it
stops PATCH checks before any write and reports them as `INCONCLUSIVE` with the
safety signal `unverified_state_authority`. That scan confirms only the BOLA
issue, with 60% conclusive coverage.

The HTML report renders in English by default (`--report-lang zh-CN` renders
Simplified Chinese) and includes identity/resource and field/restoration
summaries before raw evidence, remediation/retest guidance, a strict offline
`Content-Security-Policy`, and offline endpoint search/status filters.
The JSON uses `report_schema_version` 2, including the top-level
`read_authorization` summary and the optional `AUTHORIZED` result for an
explicitly permitted identity/resource pair (not present in this fixture).
See [VERIFICATION.md](../VERIFICATION.md) for the full test scope.

These numbers describe only the bundled fixture. They are not a claim about
coverage, false positives, or false negatives on another API.

## VAmPI

`vampi/` holds the helper scripts for the
[VAmPI case study](../docs/case-studies/vampi.md): `run_vampi.py` starts a VAmPI
checkout on 127.0.0.1 without the Flask debugger, and `prepare_config.py`
creates two test accounts in it and fills a configuration drafted with
`granttrace init`. Run them only against a VAmPI instance you started yourself.

## crAPI

`crapi/` holds the helper files for the
[crAPI case study](../docs/case-studies/crapi.md): `no-chatbot.compose.yml`
lets crAPI's gateway start without its LLM chatbot, and `prepare_config.py`
creates the test users and their objects and fills a configuration drafted with
`granttrace init`. Run them only against a crAPI instance you started yourself.

## GitHub Actions

[`github-actions/granttrace-security-gate.yml`](github-actions/granttrace-security-gate.yml)
is an example pull request workflow for the security gate of `granttrace diff`:
it scans the base branch and the pull request against a service the job starts
locally and fails on new confirmed findings or a decrease in conclusive
coverage. Read [the CI gate guide](../docs/ci-gate.md) before you adapt it.

[`github-actions/granttrace-scan.yml`](github-actions/granttrace-scan.yml) runs a
single read-only scan with the GrantTrace action (`uses: ysc070528/granttrace@v3.0.0`)
and reads the test credentials from repository secrets through `${OWNER_TOKEN}`
references in the configuration.

## Mock server

`mock-server/` holds the OpenAPI specification and configuration of the local
mock target that the tests and verification scripts scan. See
[its README](mock-server/README.md).

## Shared gateway key

`shared-gateway-key/` is a configuration and specification for an API whose
operations all need an application-level gateway key (identical for every test
account) and the caller's own Bearer token. The key is listed in
`identity_isolation.shared_gateway_headers`; without that entry, configuration
validation refuses the shared value. Reports mark such a scan with
`"backend_identity_binding": "unverified"`: GrantTrace checks the specification,
not how the server identifies callers. The values are placeholders.
