# Contributing to GrantTrace

[中文](CONTRIBUTING.zh-CN.md) · [Back to the README](README.md)

Everyone taking part in this project is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md). Report security problems in GrantTrace
privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

All code lives in the `granttrace` package: `granttrace/cli.py` is the command
line, `granttrace/auditor.py` the scan engine (its class keeps the early name
`APISentinelAuditor`; `granttrace.GrantTraceAuditor` is the public alias) and
`granttrace/mock_server.py` the local mock target used by the tests
(`python -m granttrace.mock_server`, with the specification and configuration in
`examples/mock-server/`). The regression suite lives under `tests/`.

Use Python 3.10 or newer. Create a branch from the latest `main`, then install
the development dependencies:

```bash
git switch -c your-change
python -m pip install -e ".[dev]" "setuptools>=77" wheel
```

Run the regression suite, the verification scripts CI runs and Ruff before
opening a PR:

```bash
python -m unittest discover -s tests
python scripts/verify_pr42_adversarial.py
python scripts/verify_pr43_integration.py
python scripts/verify_authorization_coverage.py
python scripts/verify_authorization_coverage.py --generic-http
python scripts/verify_business_scenarios.py
python scripts/verify_examples.py
python scripts/verify_ci_gate.py
python scripts/verify_install.py
python -m ruff check .
```

Measure coverage with the actual regression suite:

```bash
python -m coverage erase
python -m coverage run -m unittest discover -s tests
python -m coverage report
python -m coverage xml
python -m coverage json
```

Mypy is a blocking CI check and must report zero errors; coverage must be at least 80%:

```bash
python -m mypy
```

Keep PRs focused. Explain the problem, the resulting behavior and the checks you
actually ran. Preserve detection semantics and the write allowlist, independent
readback and recovery safeguards. Add useful regression cases for changed
behavior; do not add tests solely to raise the coverage percentage. Use only the
bundled loopback mock or isolated systems you are explicitly authorized to test.

Never commit real tokens, cookies, API keys, account credentials, production data,
or sensitive identity information. Redact examples and reports before sharing.
Report vulnerabilities through GitHub's
[Private Vulnerability Reporting](https://github.com/ysc070528/granttrace/security/advisories/new),
following [SECURITY.md](SECURITY.md), rather than a public issue.

## Output checks

Some checks compare GrantTrace's output or source with committed files, so a
change to what a scan reports fails them on purpose:

- `tests/test_output_snapshot.py` scans the bundled mock through the CLI and
  compares the JSON report, the HTML report and the console output with
  `tests/snapshots/`, after replacing run-specific values such as times and the
  loopback port. A refactor must leave the snapshots unchanged. When a change
  deliberately alters the output, regenerate them and review their diff as part
  of the change:

  ```bash
  GRANTTRACE_UPDATE_SNAPSHOTS=1 python -m pytest tests/test_output_snapshot.py
  ```

- `tests/test_committed_examples.py` compares `examples/sample_report.html` and
  `examples/sample_result.json` with a fresh `granttrace demo` run: version,
  verdicts, reasons, findings and statistics. Regenerate them after an output
  or version change, then update the generation details and numbers in
  `examples/README.md`:

  ```bash
  python scripts/verify_examples.py --update-examples
  ```

- `tests/test_real_spec_snapshot.py` pins the read-only policy's class
  (`READ`, `UNKNOWN`, `WRITE`) for every GET and HEAD operation of eight public
  specifications in `tests/data/real_specs/` (crAPI, VAmPI, Petstore, GitHub,
  Stripe, NetBox, Azure Compute, Azure Storage). A change to the classification rules that moves any of them
  fails it, and a `WRITE` that becomes `READ` or `UNKNOWN` is listed first.
  When the move is intended, rewrite the snapshot and review every moved
  operation in its diff:

  ```bash
  python scripts/update_real_spec_snapshot.py
  ```

- `scripts/verify_pr43_integration.py` pins the source of seven write-safety
  methods in `granttrace/auditor.py`, listed in its `PR42_METHOD_SHA256`; changing
  any of them fails CI. `tests/test_module_boundaries.py` fails when production
  code uses another module's private member: make the helper public instead.

## Versioning

GrantTrace follows [Semantic Versioning](https://semver.org/) from 3.0.0 on. The
public interface is the command line (commands, options, exit codes), the
configuration format, the JSON report (`report_schema_version`), the comparison
JSON (`comparison_schema_version`), SARIF output and the names exported by
`import granttrace`.

- **Major** (4.0.0): an existing command, option or configuration key is removed
  or changes meaning; a configuration that passed validation is refused; a field
  of a JSON report is removed or changes type; an exit code changes meaning.
- **Minor** (3.1.0): new commands, options, checks, configuration keys or
  additive report fields; a check that becomes more conservative.
- **Patch** (3.0.1): bug fixes that keep the interface.

Security is the exception: a fix that makes GrantTrace send fewer requests, or
turns a result that was wrongly `SECURE` or `CONFIRMED` into `INCONCLUSIVE`, may
ship in a minor or patch release. The changelog then lists it under
**Upgrade notes** with what to change. Internal modules (anything not exported
by `granttrace/__init__.py`) can change in any release.

## Branch naming

Use a prefix that describes the purpose of the change, followed by a short,
descriptive topic:

- `feat/<topic>` for features.
- `fix/<topic>` for bug fixes.
- `docs/<topic>` for documentation changes.
- `refactor/<topic>` for refactoring.
- `test/<topic>` for test changes.
- `chore/<topic>` for maintenance.
- `release/vX.Y.Z` for release preparation.

Examples: `fix/openapi-array-validation`, `docs/windows-installation`, and
`chore/release-metadata`.

Avoid tool-specific prefixes in new branches.
