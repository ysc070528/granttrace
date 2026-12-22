# GrantTrace Verification

Detailed historical release verification records are archived in
[release verification history](docs/history/release-verification-history.md).

## v2.8.2 security maintenance release acceptance - 2026-12-11

Status: **release candidate on `maint/2.8.2`; not tagged, not published and not
approved for release.** The candidate that was frozen at
`c5af76e8ac5dfa49810a1a8860baa78df7b1b9b4` has been changed since, so the checks
were repeated on 2026-12-22, for `3063ceefbc0d456578f42776f735f7f290ab562e`. The
commit that adds this record changes only this file.

The tentative release date in the heading above and in `CHANGELOG.md`,
`2026-12-11`, has passed; the maintainer sets the actual one. Physical Windows
x64 real-machine acceptance is pending on the final commit.

This candidate is based on `v2.8.1` (`1709c279800292e90ac26a6de967260c940fa21a`).
It backports three `3.0.0` security fixes and changes nothing else:

- non-401 credential rejections no longer conclude `SECURE`;
- reports and the digests they record leave out the scanner's own credentials
  in the echo forms that the report privacy section of
  [docs/advanced.md](docs/advanced.md#报告隐私与---include-sensitive-evidence)
  lists, with or without `--include-sensitive-evidence`, within the limits
  listed there ([#125](https://github.com/ysc070528/granttrace/issues/125)).
  Reports remain sensitive;
- default reports redact e-mail addresses, JWTs, `Bearer` and `Basic` values,
  `password=` style assignments and URLs that touch Chinese or other non-ASCII
  text.

Changes since `c5af76e`:

- `57e2ec0` and `83cf9ed`: the third fix. It also finds URLs in linear time,
  which settles limitation (1) of the earlier record for long runs of `/`.
- `33bf12a` and `ee0053f`: percent-encoded echoes of a credential are redacted
  whichever characters the server's encoder escapes, and so is what a
  percent-encoded cookie decodes to.
- `545bf08` and `796379b`: two side effects of the #125 fix are corrected.
  Cookie settings and the padding of a base64 credential are no longer replaced
  all over the evidence, and a short credential no longer renames the report's
  own fields.
- `3063cee`: the changelog and the guide describe these changes.

See [CHANGELOG.md](CHANGELOG.md) and the
[2.8.x security maintenance policy](SECURITY.md#28x-security-maintenance).

Status legend:

- **Verified**: done, with the result shown.
- **Pending**: not done yet; the row says who does it.
- **Not applicable**: does not apply to this record.
- **Blocked**: could not be checked by whoever made this record, for the reason given.

| Check | Status | Result |
|---|---|---|
| Affected published versions | Verified | Non-401 credential rejections and the clear-text echoes of #125: as recorded below. In addition, on the tagged sources of `v2.7.1`, `v2.8.0` and `v2.8.1`, each: 7 of 7 probe values that touch Chinese text stay in a default report; 6 of 6 percent-encoded forms of an HTTP Basic password, 4 of 4 of a bearer token with `~!*/` and what the cookie of an Express session decodes to stay in both modes. `3063cee` keeps none of them |
| Full regression suite, local | Verified | Fresh clone of `3063cee` on Linux x86_64, CPython 3.9.25, 3.12.3 and 3.14.6, matching the `test.yml` matrix of this line. On each: `pytest` 2,086 passed (25,630 subtests on 3.12 and 3.14; the pytest available for 3.9 does not count subtests); 0 failed; 0 skipped. The test files ran in four parallel processes, each file once |
| Test coverage | Verified | Local `coverage.py` 7.18.0 over `pytest` on 3.12.3 (`branch = true`; required minimum 80%): combined statement+branch **92.35%**; statements **93.87%** (11,889 of 12,665); branches only **89.24%** (5,558 of 6,228). Remote ([run 50991595911](https://github.com/ysc070528/granttrace/actions/runs/50991595911)): **92.21%** on Python 3.9, **92.34%** on 3.12 and **92.35%** on 3.14 |
| Static analysis and dependency audit | Verified | `ruff check .` (ruff 0.17.8): 0 issues. `mypy` (2.5.0): 0 issues in 37 source files. `pip-audit --strict` (2.10.1): 0 known vulnerabilities (`pyyaml` 6.0.5) |
| Acceptance scripts | Verified | On 3.12.3, all 8 runs exited 0: `verify_pr42_adversarial.py`; `verify_pr43_integration.py`; `verify_authorization_coverage.py` (authoritative and `--generic-http`); `verify_business_scenarios.py`; `verify_examples.py`; `verify_ci_gate.py`; `verify_install.py` |
| New tests on the earlier code | Verified | 9 tests are new since `c5af76e`. Against its package (with `sanitize_evidence` as the new `sanitize_record`), 8 of them fail, and so do the two end-to-end tests that gained an encoding; the ninth is a control that must pass on both. The tests of the third fix, of the percent-encoded echoes and of the cookie settings were committed before the fixes |
| End-to-end probes | Verified | A Node.js 22 server echoes HTTP Basic credentials and an Express session cookie as Node code writes them: `encodeURIComponent`, `encodeURI`, `URLSearchParams`, `querystring.escape`, a nested `next=` parameter, decoded cookies, `JSON.stringify` and `util.inspect`. `3063cee` writes none of them to the HTML, JSON and SARIF reports or the console, in both modes; `c5af76e` writes both passwords to the HTML and JSON reports. A second server echoes nothing; 46 scans of it use 23 ways to write tokens, cookies, API keys, names and passwords, in both modes. The verdicts are the same in all of them, and the same as with `v2.8.1` and `c5af76e`. The evidence is that of a plain bearer token except in 9 scans, where the configured name or password is an ordinary word of the responses (`en`, `test`, `user`, `owner`) |
| Wheel and `sdist` | Verified | Built from a clean copy with `python -m build` (1.6.1); `twine check --strict` (7.0.0) passed for both |
| Documentation and workflows | Verified | 43 Markdown files; 212 relative links and anchors; 0 broken. All GitHub Actions pinned to 40-character commit SHAs |
| Remote CI, CodeQL and Windows portable runs on `3063cee` (`on: push`) | Verified; must pass again on the final commit | GrantTrace CI [run 50991595911](https://github.com/ysc070528/granttrace/actions/runs/50991595911) passed all 6 jobs (`Ruff`, `Mypy`, `Runtime dependency audit`, `test (3.9)`, `test (3.12)`, `test (3.14)`). On CPython 3.9.25, 3.12.16 and 3.14.11 each: `unittest` 2,086 tests OK and `pytest` 2,086 passed. CodeQL [run 50991596060](https://github.com/ysc070528/granttrace/actions/runs/50991596060) and Windows x64 portable [run 50991595981](https://github.com/ysc070528/granttrace/actions/runs/50991595981) also passed (`source_commit: 3063ceefbc0d456578f42776f735f7f290ab562e`, `source_tree_dirty: false`, `version: 2.8.2`). Before tagging, all three workflows must pass on the final commit, and its artifacts are the ones to accept and publish |
| CodeQL alerts on `maint/2.8.2` | Blocked; Pending maintainer | The code-scanning API was not accessible to the integration that made this record (HTTP 403). The hashing that [#19](https://github.com/ysc070528/granttrace/security/code-scanning/19) reports, dismissed as a false positive, is unchanged: a report's digests are still taken after every configured credential form has been replaced. The maintainer confirms `0` open alerts on `maint/2.8.2` before tagging |
| Windows x64 portable ZIP on a clean Windows host | Pending | Maintainer, on the final commit: download `GrantTrace-v2.8.2-Windows-x64.zip` from that commit's `GrantTrace Windows portable` run, not from an earlier one, verify its SHA-256 against `SHA256SUMS.txt` and `windows-portable-build.json` (`source_commit` equal to the final commit), and follow [docs/release-checklist.md](docs/release-checklist.md) as described in the earlier record below |
| Release date in `CHANGELOG.md` and this record | Pending | Maintainer. The `2.8.x` security maintenance end date stays `2027-06-30` |
| Known non-blocking limitations | Recorded | (1) **Availability**: in a default report, the e-mail pattern still takes quadratic time on a value without a break, as in every `2.8.x` release: 12 minutes, extrapolated, for 1 MiB of percent-encoded text. No credential is disclosed; `3.0.0` has a linear pattern, and the maintenance policy does not cover it. (2) **Plan and role matrix**: `--dry-run` lists at most 100 operations, followed by `[ITEM_LIMIT]`, and the role matrix of a report stops after about 1,000 values. The results of a scan are complete. Fixed in `3.0.0` only. (3) **Credential redaction and report handling**: redaction covers the echo forms and limits in [docs/advanced.md](docs/advanced.md#报告隐私与---include-sensitive-evidence); reports are written with default process permissions and remain sensitive data; Windows portable binaries are not code-signed. (4) **Cross-platform tests** and (5) **test path**: as (3) and (4) in the earlier record below |
| Tag, GitHub Release, PyPI and post-release checks | Pending | Not tagged and not published. The conditions are those of the earlier record below, on the final commit |

### Record of the candidate frozen at `c5af76e`

The record below was made before the changes listed above, and is kept as it
was. Its **Pending** rows show the state at that time; the table above gives the
current state.

Status: **frozen pre-release candidate on `maint/2.8.2`; not tagged, not
published and not approved for release.** Tentative target release date:
`2026-12-11` (UTC; must be updated if actual publication is delayed). Physical
Windows x64 real-machine acceptance is pending on this frozen commit.

This candidate is based on `v2.8.1` (`1709c279800292e90ac26a6de967260c940fa21a`).
It backports two `3.0.0` security fixes and changes nothing else:

- non-401 credential rejections no longer conclude `SECURE`;
- reports and the digests they record leave out the scanner's own credentials
  in the echo forms that the report privacy section of
  [docs/advanced.md](docs/advanced.md#报告隐私与---include-sensitive-evidence)
  lists, with or without `--include-sensitive-evidence`, within the limits
  listed there ([#125](https://github.com/ysc070528/granttrace/issues/125)).
  Reports remain sensitive.

See [CHANGELOG.md](CHANGELOG.md) and the
[2.8.x security maintenance policy](SECURITY.md#28x-security-maintenance).

The local regression, acceptance-script and probe results below are for
`a9ba07ff322ba3019009b39b47a1d2a801dc6adb` unless a row names another commit.
Subsequent commits before this freeze commit are:
`8e0c3d04b29ab456a5360cfc4ea983230dc98531` (`CHANGELOG.md` wording only),
`b3a599eabc15b6606cda1b9beaca73aac59d1603` (the initial `VERIFICATION.md`
record), `d3b4feb57c095ef93b7c008dc77868ee81c63b7f` (workflow triggers for
`maint/**` and an experimental `platforms` job across
`.github/workflows/{test,codeql,windows-package}.yml`), and
`b6eba0c6eb8c515833ce8c1e85876d25853efcc6` (TREE
`74b8eaba5eb5d3de6a54feee8b7f5abc74e0643d`, which removed only the added
`platforms` job from `.github/workflows/test.yml` while keeping `maint/**`
triggers and all six original `2.8.x` CI jobs). None of those commits, nor this
documentation-only freeze commit (`CHANGELOG.md`, `VERIFICATION.md`,
`README.md`, `README.zh-CN.md`), modifies any product or test source file
relative to `a9ba07f` / `b3a599e`.

| Check | Status | Result |
|---|---|---|
| Affected published versions | Verified | The same probes were run against tags `v2.8.0` and `v2.8.1` and against the wheels downloaded from PyPI. Non-401 credential rejections: 10 of 23 invariants hold; 8 of 12 credential-rejection signals conclude `SECURE`. Issue #125: configured credentials are written 48 times by default and 244 times with `--include-sensitive-evidence`, plus 56 digests of credential-echoing responses in each mode |
| Full regression suite, local | Verified | Fresh clones of `a9ba07f` on Linux, CPython 3.9.25, 3.12.3 and 3.14.6, matching the `test.yml` matrix of this line, in a working directory whose path does not contain `granttrace`. On each: `unittest` 2,077 tests OK; `pytest` 2,077 passed (25,544 subtests on 3.12 and 3.14; the pytest available for 3.9 does not count subtests); 0 failed; 0 skipped. A first run in a working directory under a path containing `granttrace` failed one test on each interpreter: `tests/test_onboarding_cli.py` takes every stderr line containing `granttrace` for a command, and the temporary path appears in an error message. `b205252` fails the same way there; the test is unchanged |
| Test coverage | Verified | Remote GitHub Actions CI on `b6eba0c` ([run 48718203091](https://github.com/ysc070528/granttrace/actions/runs/48718203091), `branch = true`; required minimum 80%): **92.21%** on Python 3.9, **92.34%** on Python 3.12 and **92.34%** on Python 3.14. Local `coverage.py` over `unittest` on `a9ba07f`: combined statement+branch **92.21%** on 3.9, **92.34%** on 3.12 and **92.35%** on 3.14; statements **93.78–93.88%** (11,833 of 12,618 on 3.9; 11,846–11,848 of 12,620); branches only **89.02–89.23%** (5,537–5,550 of 6,220) |
| Static analysis and dependency audit | Verified | On `a9ba07f`: `ruff check .` (ruff 0.17.6): 0 issues. `mypy` (2.4.1): 0 issues in 37 source files. `pip-audit --strict` (2.10.1): 0 known vulnerabilities (`pyyaml` 6.0.4) |
| Acceptance scripts | Verified | On every interpreter, these exited 0: `verify_pr42_adversarial.py`; `verify_pr43_integration.py`; `verify_authorization_coverage.py` (authoritative and `--generic-http`); `verify_business_scenarios.py`; `verify_examples.py`; `verify_ci_gate.py`; the `granttrace diff` gate. `verify_install.py` exited 0 with the standalone CPython 3.9. It builds with the interpreter's own setuptools, so on Debian's system 3.12 (setuptools 68.1.2, which cannot read the PEP 639 `license` field) and on the standalone 3.14 (no setuptools) it stopped before its checks; rerun from each job's virtual environment (setuptools 84.2.1), it exited 0 |
| Regression tests first | Verified | Each fix's tests were committed before the fix and failed on the code without it. Credential rejections: 2 tests and 227 subtests failed. Credential forms: 9 tests and 2 subtests failed; 18 controls passed. Digests: 5 failed. All pass after the fixes. The follow-up for tokens of other authentication schemes, lower-case percent-encoding and JSON escapes was committed in `557fbbc`, before its fix `b318fa2`: on `b205252`, 15 subtests in 5 of the 28 tests in `tests/test_sensitive_evidence_credentials.py` failed; on `a9ba07f` all 28 pass |
| End-to-end probes on `aaf4d62` and `a9ba07f` | Verified | Non-401 credential rejections: 23 of 23 invariants hold. Issue #125: 0 credentials and 0 credential-dependent digests in 11 outputs, in both modes; business evidence kept with the option; the same verdicts in both modes; 9 of 9 invariants hold. A further probe covers tokens of other authentication schemes echoed without the scheme word (ApiKey, DPoP, MAC), lower-case percent-encoding and JSON escapes: on `b205252`, 75 of 156 unit invariants and 7 of 11 end-to-end invariants hold; on `a9ba07f`, 156 of 156 and 11 of 11, with the same verdicts, exit codes and requests. These probes cover the forms they list, not every transformation a server can apply |
| Wheel, `sdist` and release checks | Verified | Built from a fresh clone of `a9ba07f` with `python -m build`; `twine check --strict` passed; a local replay of the release workflow's name, version (`2.8.2` in `pyproject.toml` and `core/__init__.py`) and metadata checks passed |
| Documentation and workflows | Verified | 43 Markdown files; 212 relative links and anchors (including updated repository-relative `docs/advanced.md` links in `README.md` and `README.zh-CN.md`); 0 broken. All GitHub Actions pinned to 40-character commit SHAs |
| CodeQL, local (cross-check) | Verified (matched by remote CodeQL review on `b6eba0c`) | Local CodeQL CLI 2.27.6, `codeql/python-queries` 1.9.2, default suite on `a9ba07f`: `0` `py/clear-text-storage-sensitive-data` results and `2` `py/weak-sensitive-data-hashing` results (`core/evidence.py:152`, 4 flows; `tests/test_sensitive_evidence_credentials.py:91`, 4 flows), matching the remote GitHub CodeQL scan on `b6eba0c` recorded below |
| Remote CI, CodeQL and Windows portable runs on `maint/2.8.2` (`b6eba0c`) | Verified (pre-freeze on `b6eba0c`); rerun pending on frozen commit | On `b6eba0c6eb8c515833ce8c1e85876d25853efcc6` (TREE `74b8eaba5eb5d3de6a54feee8b7f5abc74e0643d`, `maint/2.8.2` `on: push`): **GrantTrace CI** [run 48718203091](https://github.com/ysc070528/granttrace/actions/runs/48718203091) (#321) passed all 6 original `2.8.x` jobs (`Ruff`, `Mypy`, `Runtime dependency audit`, `test (3.9)` coverage **92.21%**, `test (3.12)` coverage **92.34%** with GrantTrace security gate `PASSED`, `test (3.14)` coverage **92.34%**); the experimental `platforms` job (`macos-latest` and `windows-latest`) added in `d3b4feb` failed on five pre-existing `v2.8.1` test files and was withdrawn in `b6eba0c`, so it did not run on `b6eba0c` and is not claimed as passed. **CodeQL** [run 48718203803](https://github.com/ysc070528/granttrace/actions/runs/48718203803) (#305, `Analyze Python`) passed; on `Branch: maint/2.8.2`, maintainer `@ysc070528` reviewed all 4 `Show paths` for each open alert (`0` `py/clear-text-storage-sensitive-data` alerts) and formally dismissed [#19](https://github.com/ysc070528/granttrace/security/code-scanning/19) (`core/evidence.py:152`, `false positive`, `2026-12-11T08:36:33Z`, scoped to `_Sanitizer.digest` -> `body_sha256` after redacting known configured credential forms with all 4 paths starting from synthetic test constant `BASIC_PASSWORD`) and [#18](https://github.com/ysc070528/granttrace/security/code-scanning/18) (`tests/test_sensitive_evidence_credentials.py:91`, `used in tests`, `2026-12-11T08:36:30Z`, scoped to test helper `sha256_hex` hashing synthetic test credentials), resulting in **`0 Open` / `2 Closed`** on `maint/2.8.2`. **GrantTrace Windows portable** [run 48718203107](https://github.com/ysc070528/granttrace/actions/runs/48718203107) (#251, `Windows x64 portable`) passed (`source_commit: b6eba0c6eb8c515833ce8c1e85876d25853efcc6`, `source_tree_dirty: false`, `version: 2.8.2`). All three workflows must pass again on the pushed frozen release commit (with `0` new open CodeQL alerts on `maint/2.8.2`) before tagging; pre-freeze `b6eba0c` artifacts must not be substituted for the frozen commit's artifacts |
| Windows x64 portable ZIP on a clean Windows host | Pending | Pending on the frozen release commit; recorded externally; archived here after release. Maintainer: download `GrantTrace-v2.8.2-Windows-x64.zip` from the `GrantTrace Windows portable` run bound to the pushed frozen commit (do not substitute pre-freeze `b6eba0c` run `48718203107`), verify three-way SHA-256 against `SHA256SUMS.txt` and `windows-portable-build.json` (`source_commit` equal to the frozen commit), extract into clean paths and run `Start-Demo.bat`, offline HTML inspection, isolated-PATH CLI/`diff` checks, and cleanup per [docs/release-checklist.md](docs/release-checklist.md). Record the result outside the repository with the frozen commit SHA, run ID and ZIP SHA-256, and archive it here after release in a documentation-only change |
| Release date in `CHANGELOG.md` and this record | Verified | Tentative target release date set to `2026-12-11` (UTC; must be updated if actual publication is delayed). The `2.8.x` security maintenance end date remains confirmed as `2027-06-30` in [SECURITY.md](SECURITY.md#28x-security-maintenance) and [SECURITY.zh-CN.md](SECURITY.zh-CN.md#28x-安全维护) (unchanged) |
| Known non-blocking limitations | Recorded | (1) **Availability note (`_URL_PATTERN`)**: the relative-URL branch in `core/evidence.py` can exhibit quadratic regex backtracking on pathological bodies containing long runs of consecutive `/` characters in default and opt-in digest/text paths (no credential disclosure; deferred to a future `2.8.x` patch). (2) **Credential redaction & report handling limits**: redaction covers the echo forms and limits documented in [docs/advanced.md](docs/advanced.md#报告隐私与---include-sensitive-evidence) (such as the 8-character minimum for derived base64/Basic/custom-scheme forms and non-JSON escape limits); reports are written with default process permissions and remain sensitive data; Windows portable binaries are not code-signed. (3) **Cross-platform CI matrix scope**: full macOS/Windows `pytest` portability updates remain in `3.x`; on `2.8.x`, `test.yml` runs on Linux Python 3.9 / 3.12 / 3.14 while Windows distribution verification is covered by `GrantTrace Windows portable` and physical Windows x64 acceptance. (4) **Test-path caveat**: `tests/test_onboarding_cli.py` expects working-directory paths not to contain `granttrace` (test-only; no product impact) |
| Tag, GitHub Release (marked latest until v3.0.0 is published), PyPI and post-release checks | Pending | Not tagged and not published. Under the `v2.8.2`-first release sequence, `v2.8.2` is marked `latest` on GitHub Releases until `v3.0.0` is published and takes over `latest`. Requires green `GrantTrace CI`, `CodeQL` (`0` open alerts on `maint/2.8.2`), and `GrantTrace Windows portable` runs on the pushed frozen commit, accepted external physical Windows x64 real-machine verification of the frozen commit's official ZIP, verified GitHub `pypi` environment protection rules, and separate maintainer release authorization |

## v2.8.1 pre-release acceptance - 2026-12-02

Status: **release candidate prepared on `release/v2.8.1`** (see [CHANGELOG.md](CHANGELOG.md) for the full 2.8.1 scope).

| Check | Result |
|---|---|
| Full regression suite & coverage | `unittest` and `pytest` suites (2,042 tests, 0 failures, 0 errors); branch-aware coverage **92.25%** across 12,452 statements and 6,140 branches (required minimum 80%) |
| Static analysis | `ruff check .` (0 issues) and `mypy` across 37 source files (0 issues) |
| Acceptance scripts | All 7 CI integration scripts exited 0: `verify_pr42_adversarial.py`, `verify_pr43_integration.py`, `verify_authorization_coverage.py` (authoritative and `--generic-http`), `verify_business_scenarios.py`, `verify_examples.py`, `verify_ci_gate.py` and `verify_install.py` |
| Unpacked `sdist` & isolated wheel install | Built wheel and `sdist` via `setuptools.build_meta`; unpacked `sdist` outside the Git checkout and ran `pytest` (100% passed, 0 failures, 0 errors); verified fresh external virtual-environment wheel install via `scripts/verify_install.py --wheel` |
| Documentation & workflows | 44 Markdown files, 248 internal and same-repository links and anchors (0 broken links or anchors); all GitHub Actions pinned to 40-character commit SHAs |

## v2.8.0 release and post-release verification - 2026-12-02

Status: **published** ([GitHub Release `v2.8.0`](https://github.com/ysc070528/granttrace/releases/tag/v2.8.0) and [PyPI `granttrace 2.8.0`](https://pypi.org/project/granttrace/2.8.0/)).
Release commit: `71481d6c40cc3c4bdb83a981896e5a613b4908f3` on `main` (the GitHub-signed Squash merge of [#119](https://github.com/ysc070528/granttrace/pull/119)).

Earlier pre-release candidate records (`4914f03` and `1908513`, neither tagged) are archived in [release verification history](docs/history/release-verification-history.md). In addition to the 2.8.0 read-only request classification (`WRITE` / `READ` / `UNKNOWN`), caller credential isolation, `granttrace diff`, and CI regression gate, `71481d6c` includes the final pre-release security fixes (#119):

- **Shared gateway headers and anonymous baseline**: `BROKEN_AUTH` and Anonymous `BOPLA` field rules report `INCONCLUSIVE` (`anonymous_without_shared_gateway_header`) when the Owner sends an authorized shared gateway header that Anonymous omits.
- **Credential acceptance before concluding `SECURE`**: Visitor and role denials conclude `SECURE` only when credential acceptance is shown; HTTP `401` is never excused by an own-resource baseline (`subject_denied_with_401`), per-request tracing fields (`request_id`, `trace_id`, `timestamp`, including empty/null values) are stripped across clean HTTP `401`/`403`/`404` and HTTP `200` soft-denial JSON envelopes and RFC 9457 problem bodies (`subject_denial_same_as_anonymous`), and Visitor `BOPLA` without `visitor_self` requires a complete, decidable Anonymous control observation.
- **Expanded GET and action-switch write vocabulary**: `charge`, `payout` and `open` (including plural verb prose such as `"Opens all tickets"` / `"Open all tickets"`, and query/body action switches such as `?action=openTicket`, `?action=v1.openTicket` and `?action=tickets.openticket`) are refused as write signals while read noun/adjective phrases stay allowed.
- **Documentation**: English and Chinese guides align on request order, 2.8.0 `INCONCLUSIVE` compatibility notes, and `summary` veto / `specification_metadata_clearance` rules.
- **Live benchmark case studies**: VAmPI (`f16052d`, vulnerable and secure modes, 17 checks, 14 GET requests per mode) and OWASP crAPI (`v1.1.6`, standard and field-rule scans, 53 checks, 43 GET requests per scan) were verified on `127.0.0.1` (#117).

| Check | Result |
|---|---|
| CI on `main` (`71481d6c`) | GrantTrace CI [run 46811239397](https://github.com/ysc070528/granttrace/actions/runs/46811239397) (Ruff, Mypy, tests on 3.9 / 3.12 / 3.14, runtime dependency audit), CodeQL [run 46811239523](https://github.com/ysc070528/granttrace/actions/runs/46811239523) (`0` open alerts) and Windows x64 portable [run 46811239516](https://github.com/ysc070528/granttrace/actions/runs/46811239516): all passed |
| Local 6-interpreter matrix | Full `unittest` and `pytest` suites (2,029 tests, >25,100 subtests), >92.4% branch coverage, all 7 CI integration scripts (`verify_pr42_adversarial.py`, `verify_pr43_integration.py`, `verify_authorization_coverage.py`, `verify_business_scenarios.py`, `verify_examples.py`, `verify_ci_gate.py`, `verify_install.py`), `ruff check .`, `mypy` (35 source files, 0 issues), `pip-audit --strict` (0 vulnerabilities), and all 1,421 real-specification operations (`tests/test_real_spec_snapshot.py`) passed under an active loopback-only socket guard |
| Windows x64 portable (`71481d6c`) | Built on Windows Server 2025 (`python 3.14.5`, `pyinstaller 6.22.3`): `GrantTrace-v2.8.0-Windows-x64.zip` (`10,986,173` bytes, SHA-256 `e8ba355ddf8046e392fcaa04240bc83c5e2eacaef732cdddb88c307e9e895c5a`), `granttrace.exe` (`3,371,568` bytes, SHA-256 `5bc9b38673fd6488737ae5664c0face366e7dbfe7f5bd6cd8dcb7c7c72947f8f`). Verified both in CI and downloaded onto a local Windows x64 host with `scripts/verify_windows_portable.py` (extracted into paths with spaces and Chinese characters outside the checkout, Python stripped from child `PATH`, active and `--read-only` demos, YAML `--dry-run`, `diff` security gate exit codes 0/1/2/3, workflow-command escaping, `Start-Demo.bat`, and `0` lingering processes) |
| PyPI Trusted Publishing & smoke check | Published from tag `v2.8.0` via OIDC in [run 46813362662](https://github.com/ysc070528/granttrace/actions/runs/46813362662). Published PyPI distributions: `granttrace-2.8.0-py3-none-any.whl` (SHA-256 `b899cdcd4778cc3863b2fd5cc084aaec2471deb161a50983ad12dde9cf46cb06`) and `granttrace-2.8.0.tar.gz` (SHA-256 `ecb5fde6a125bd6c17df19a5454b917904e7316e822dbf10d42d34e056502d20`). Installed `granttrace==2.8.0` from `https://pypi.org/simple` into a fresh virtual environment outside the checkout: `granttrace --version` reported `GrantTrace 2.8.0`, and `granttrace demo` completed with verified rollback, restored database and closed loopback port |

## v2.7.1 post-release verification - 2026-11-13

Status: **v2.7.1 is published. The PyPI distributions and the official Windows
ZIP are verified; manual acceptance on a clean Windows machine is not done.**
The [pre-release acceptance](#v271-pre-release-acceptance---2026-11-11) below is
kept unchanged as the record of the candidate.

The [GitHub Release](https://github.com/ysc070528/granttrace/releases/tag/v2.7.1)
was published on **2026-11-12 at 02:14:34 UTC**; it is neither a draft nor a
prerelease and is the latest release. The `v2.7.1` tag (a lightweight tag, as
for v2.7.0) resolves to release commit
[a279309e3950d91603d6a94346a48eeaa4e9809b](https://github.com/ysc070528/granttrace/commit/a279309e3950d91603d6a94346a48eeaa4e9809b),
the merge of #93 and the head of `main`; its tree is identical to the reviewed
#93 head `2aaae81`. PyPI lists 2.7.1 as the latest version; 2.7.0 remains, and
neither is yanked. The `v2.7.0` tag still resolves to `7362098`.

Environment: Linux x86_64 container; CPython **3.9.25** (pip 23.0.1), **3.13.18**
(pip 26.2.2) and **3.14.6** (pip 26.1.2); PyInstaller **6.22.3**, used only to read
the Windows executable's archives. No Windows host was used.

| Check | Verified result and evidence |
|---|---|
| Release-commit CI | On `a279309`: GrantTrace CI [run 42983811098](https://github.com/ysc070528/granttrace/actions/runs/42983811098), CodeQL [run 42983811137](https://github.com/ysc070528/granttrace/actions/runs/42983811137) and Windows x64 portable [run 42983811160](https://github.com/ysc070528/granttrace/actions/runs/42983811160): all passed |
| PyPI publication workflow | [Run 43141489539](https://github.com/ysc070528/granttrace/actions/runs/43141489539): **manual `workflow_dispatch` from `main`** at 02:27:03 UTC, 12.5 minutes after the Release was published, not the `release` event. Both jobs passed: it validated the official v2.7.1 Release, checked out `a279309`, checked tag, project and runtime versions, built both distributions, passed `twine check --strict`, logged their SHA256s and published them with Trusted Publishing. No `release`-event run exists for v2.7.1, unlike 2.5.3, 2.6.0 and 2.7.0; the cause is not visible in the Actions data |
| PyPI distributions | `granttrace-2.7.1-py3-none-any.whl`, 199,423 bytes, SHA256 `85d0fa730beaf232ff9e9f9ead35f5044e929179e8fca440f30ca50982a253d5`; `granttrace-2.7.1.tar.gz`, 1,575,805 bytes, SHA256 `aeb55cd642f3645af477c514d11ee21a33608ccab6ff7b6e1030323b1033b846`; uploaded at 02:27:50 and 02:27:52 UTC. The downloaded files match PyPI's digests and the publishing run's log. All 37 source files in the wheel and all 173 non-generated files in the sdist are byte-identical to `v2.7.1`; the sdist contains the pre-release record, so it was built from the tag, not the candidate `37eef7b` |
| PyPI metadata | `Version: 2.7.1`, the unchanged `Summary`, `Requires-Python: >=3.9`, `Requires-Dist: PyYAML>=6.0`, `License-Expression: Apache-2.0`. The Markdown long description is the 2.7.1 README: it states that GrantTrace sends no PATCH, PUT or DELETE and describes the refusal; "never writes to your API" is gone |
| Fresh PyPI installations | `pip install granttrace==2.7.1` from public PyPI in new virtual environments on CPython 3.9.25, 3.13.18 and 3.14.6; pip's report shows the wheel with SHA256 `85d0fa73…`. Each install: `GrantTrace 2.7.1`; `core` from `site-packages`; the new `--help` text (no "mass-assignment auditor"); `granttrace demo` exits 0 with BOLA and mass assignment confirmed, rollback verified, the database restored and the server stopped |
| 2.7.1 refusal, installed from PyPI | A request recorder listened on the container's non-loopback address `192.0.2.2`. Scans of it without `--config`, with `{}` and with `--write-endpoint` but no configuration, and scans of `localhost.evil.com`, `127.0.0.1.nip.io` and `2130706433`, each exited 2 with the refusal and wrote no report; the recorder received **0 requests**. A configured scan of the same address was not refused, printed `Scan target`, and reached it (11 requests). A loopback scan of the bundled mock without identities ran with the mock-identity warning; the README development flow with `config.example.json` confirmed 1 finding; a remote dry run without identities sent 0 requests and pointed to `--init-config`. Same results on all three interpreters |
| Installed-wheel validation | `scripts/verify_install.py --wheel` with the PyPI wheel passed on 3.13.18 and 3.9.25: read-only scan passed with 0 PATCH, the external active scan blocked without state authority with 0 PATCH, the database restored, versions in HTML and JSON checked, 0 requests for the offline plan, the draft configuration blocked, run outside the source tree |
| Official Windows ZIP | Downloaded from the Release: `GrantTrace-v2.7.1-Windows-x64.zip`, 10,749,522 bytes, SHA256 `87865c576388330f19f9b943f2c35198dd522f57086c0cd23764712c491ff28d`. It matches the Release's `SHA256SUMS.txt` (`sha256sum -c`: OK; the file has Windows line endings and SHA256 `09305d899e9d854d5c6bdeb4c1036787cd099222140e050dbbbc9aeb2b874ad4`), GitHub's asset digest, and the `zip_sha256` recorded by Windows run 42983811160 on `a279309` (clean tree, Windows Server 2025, Python 3.14.5, PyInstaller 6.22.3), whose `verify_windows_portable.py` passed for these bytes |
| Windows ZIP contents | Integrity test OK; 88 entries under one top folder; no absolute or parent paths. `granttrace.exe`, `Start-Demo.bat`, `README.txt`, `LICENSE` and the three demo assets are present; README and launcher show v2.7.1 with no placeholder left. `granttrace.exe` is PE32+ x86-64, 3,137,603 bytes, SHA256 `577c02d67b9828112f5d2d4f5a8fafe6e7a0924d85505c82880e07e0251005d0`, as in the build record |
| Windows executable code | Read with PyInstaller's archive readers, without running anything: the entry script `api_sentinel` and all 33 bundled `core` and `mock_server` modules are bytecode-identical to the `v2.7.1` source compiled with CPython 3.14.6. The bundled version is 2.7.1, and `is_loopback_target`, the refusal text and the `Scan target` output are present |
| Release assets timeline | The ZIP was uploaded at 02:11:10 UTC, before publication; `SHA256SUMS.txt` at 02:50:32 UTC, 36 minutes after publication |
| Links and activity | The Release notes' CHANGELOG, verification-record and compare links, the PyPI project pages and the README images on `raw.githubusercontent.com` return HTTP 200. No workflow run failed after the release commit; no issue or pull request was opened since 2026-11-11 |

Not done:

- **Clean Windows machine:** nobody has extracted the official ZIP and
  double-clicked `Start-Demo.bat` on a clean Windows machine (including paths with
  spaces or Chinese characters, SmartScreen and the browser opening the report).
  The CI verification ran the same bytes on Windows Server 2025, but it does not
  exercise the 2.7.1 refusal; that the executable contains it is established from
  its bytecode, not by running it on Windows.
- **PyPI page rendering:** pypi.org served a JavaScript client challenge to this
  environment, so the rendered page was not seen; the published long description
  was read from PyPI's JSON API instead.
- VAmPI and crAPI were not re-run; the code scanning alert inventory was not read.

## v2.7.1 pre-release acceptance - 2026-11-11

Status: **accepted for release; v2.7.1 is not published.** Release candidate:
commit `37eef7b` (head of PR #93: main `61f7e05`, the merge of #92, plus the
version, the changelog date, the publishing workflow's manual choice, the
regenerated examples and release-specific documentation); the commit after it
adds only this record. PyPI's latest is 2.7.0; there is no `v2.7.1` tag or
Release.

Environment: Linux x86_64 container; CPython **3.13.18** for coverage, acceptance
scripts and the build, plus CPython **3.9.25**, **3.12.3** and **3.14.6**; PyYAML
**6.0.3**, pytest **9.2.0** (**8.4.2** on 3.9), coverage **7.17.2** (**7.10.7** on
3.9), Ruff **0.17.4**, Mypy **2.4.1**, build **1.6.1**, Twine **7.0.0**, setuptools
**84.2.1**, wheel **0.48.0**, pip-audit **2.10.1**. The Windows package was built
and checked by the GitHub-hosted `windows-2025` runner; no Windows host was used
locally.

| Check | Result |
|---|---|
| CI on main after #92 (`61f7e05`) | GrantTrace CI [run 42977306638](https://github.com/ysc070528/granttrace/actions/runs/42977306638), Windows x64 portable [run 42977306654](https://github.com/ysc070528/granttrace/actions/runs/42977306654) and CodeQL [run 42977306497](https://github.com/ysc070528/granttrace/actions/runs/42977306497): all passed |
| CI on the candidate (`37eef7b`) | 9 of 9 passed: Ruff, Mypy, tests on 3.9 / 3.12 / 3.14 and runtime dependency audit ([run 42978755482](https://github.com/ysc070528/granttrace/actions/runs/42978755482)), Windows x64 portable ([run 42978755524](https://github.com/ysc070528/granttrace/actions/runs/42978755524)), Analyze Python ([run 42978755518](https://github.com/ysc070528/granttrace/actions/runs/42978755518)) and CodeQL |
| Full regression suite | 1335 passed and 2478 subtests passed on CPython 3.12.3, 3.13.18 and 3.14.6; 1335 passed on 3.9.25; full unittest (1335 tests) passed on all four |
| Branch-aware coverage | 90.03% combined on 3.13.18 (statements 7324 / 7964, branches 3492 / 4050 = 86.22%); 89.94% on 3.9.25, 90.03% on 3.12.3 and 90.04% on 3.14.6; required minimum 80% |
| Mypy / Ruff | No Mypy issues in 32 source files; Ruff passed |
| Acceptance scripts | On each of the four interpreters: PR42 adversarial (28 tests); PR43 integration (89 tests, source `37eef7b`, clean tree); authorization coverage, authoritative and generic HTTP; business scenarios 6 / 6 (0 false positives, false negatives or inconclusive results); JSON / YAML examples (read-only exit 0, active exit 2 with external PATCH stopped before any write, 60% conclusive coverage, the mock database restored) |
| Runtime dependency audit | `pip-audit --strict` on the candidate: PyYAML 6.0.3, no known vulnerabilities |
| Generated examples | Regenerated with `scripts/verify_examples.py --update-examples`; they declare 2.7.1. Against the 2.7.0 files only the version, generation time, loopback port, result order and the User-Agent's version differ: 5 operations, 2 confirmed, 1 public and 2 secure results, 100% conclusive coverage, 21 requests |
| Wheel / sdist | Isolated `python -m build` from `git archive` of `37eef7b`; `twine check --strict` passed for both. Wheel: 43 files, no tests, caches or local configurations. Sdist: 196 entries (2.7.0: 195); against the 2.7.0 sdist built the same way, the only new file is `tests/test_cli_identity_guard.py` and none is missing. Metadata: `Version: 2.7.1`, the unchanged `Summary`, `Requires-Python: >=3.9`, `Requires-Dist: PyYAML>=6.0`, `License-Expression: Apache-2.0` |
| Clean installations | The wheel in new virtual environments on CPython 3.9.25, 3.13.18 and 3.14.6, and the sdist on 3.13.18, each outside the checkout: `granttrace --version` prints `GrantTrace 2.7.1` and `core` loads from `site-packages`; `granttrace demo` exits 0 with BOLA and mass assignment confirmed, rollback verified, the database restored and the server stopped; a scan of `https://api.example.test` without `--config` exits 2 with the refusal and writes no report. `scripts/verify_install.py --wheel` passed on the built wheel with 3.9.25 and 3.13.18: versions consistent, 0 PATCH in read-only and external active scans (the external active scan is blocked without state authority), 0 requests for the offline plan. Run from inside a virtual environment of uv's standalone CPython 3.9, the script's own venv creation fails before GrantTrace runs (the nested venv finds no standard library); it passed on 3.12.3, 3.13.18 and 3.14.6 that way |
| Version consistency | `pyproject.toml`, `core.__version__`, CLI, HTML and JSON reports and the HTTP User-Agent say 2.7.1. The Windows build and verification scripts, the Windows workflow's ZIP and artifact names (`GrantTrace-v2.7.1-Windows-x64`) and the packaged README and launcher derive it through `scripts/source_version.py`; the publishing workflow's manual choices include v2.7.1 |
| Windows x64 portable | Built from `37eef7b` (clean tree) in run 42978755524 on Windows Server 2025 with Python 3.14.5 and PyInstaller 6.22.3: `GrantTrace-v2.7.1-Windows-x64.zip`, 10,750,494 bytes, SHA256 `e69a28f35b2524ca8d53fa5dd8be43c34108bd2ce44667ced78711ed7691180b`. `scripts/verify_windows_portable.py` passed: extraction to paths with spaces and Chinese characters outside the checkout, no Python on the child PATH, `--version` and `--help`, active and read-only demos, an offline YAML plan with 0 requests, `Start-Demo.bat`, the loopback port closed and no package process left. The ZIP was not downloaded and rehashed here, and no one double-clicked it on a clean Windows machine |
| 2.7.1 changes | The refusal of a non-loopback scan without identities, the loopback parsing, the mock-identity warning and the dry-run guidance are covered by `tests/test_cli_identity_guard.py` (13 tests, 76 subtests), including a real scan of the loopback mock and the demo through `main()`. Detectors, evidence standards and report formats are unchanged: the JSON and HTML output snapshots are identical to 2.7.0, and the console snapshot gains only the `Scan target` line. VAmPI and crAPI were not re-run for this candidate |
| Secrets | A pattern scan of all 195 tracked files found no keys, tokens or JWTs; the only match is a dummy private-key marker in a redaction test. GitHub secret scanning is not enabled for the repository |
| Documentation | 27 Markdown files, 136 relative and same-repository links and anchors: 0 problems. `SECURITY.md`, the READMEs and the command-line reference describe the new requirement (#92); release-specific pages updated in #93 |

Local candidate hashes, built from `37eef7b` in the container:

```text
ca904dc0745f3d5c87d3293f8179564a3be545d56d3867812022e78d84a8a198  granttrace-2.7.1-py3-none-any.whl
78b09e95f05c823baa692c01e307c9145fc1e8cf20081ca3cd496659b2189155  granttrace-2.7.1.tar.gz
```

The publishing workflow builds the uploaded distributions from the tag. The
Release's Windows ZIP and `SHA256SUMS.txt` come from the Windows workflow run on
the release commit itself; their hashes differ from the builds above because the
build records its source commit.

Still to do: CI on the release commit, then the tag, the GitHub Release with the
Windows assets, PyPI publishing and the post-release checks in the
[release checklist](docs/release-checklist.md), including a clean Windows machine.

## v2.7.0 pre-release acceptance - 2026-11-11

Status: **accepted for release; v2.7.0 is not published.** Release candidate:
commit `750a801` (head of PR #90: main `9fc560c`, the merge of #84, plus the
release date, the publishing workflow's manual choice and release-specific
documentation); the commit after it adds only this record. PyPI's latest is
2.6.0; there is no `v2.7.0` tag or Release.

Environment: Linux x86_64 container; CPython **3.13.18** for coverage, linting,
acceptance scripts and the build, plus CPython **3.9.25** and **3.14.6**; PyYAML
**6.0.3**, pytest **9.2.0** (**8.4.2** on 3.9), coverage **7.17.2**, Ruff
**0.17.4**, Mypy **2.4.1**, build **1.6.1**, Twine **7.0.0**, setuptools
**84.2.1**, wheel **0.48.0**. The Windows package was built and checked by the
GitHub-hosted `windows-2025` runner; no Windows host was used locally.

| Check | Result |
|---|---|
| CI on main after #84 (`9fc560c`) | GrantTrace CI [run 42918318210](https://github.com/ysc070528/granttrace/actions/runs/42918318210) (Ruff, Mypy, tests on 3.9 / 3.12 / 3.14, runtime dependency audit), Windows x64 portable [run 42918318200](https://github.com/ysc070528/granttrace/actions/runs/42918318200) and CodeQL [run 42918318197](https://github.com/ysc070528/granttrace/actions/runs/42918318197): all passed |
| Full regression suite | 1322 passed and 2402 subtests passed on CPython 3.13.18 and 3.14.6; 1322 passed on 3.9.25; full unittest passed |
| Branch-aware coverage | 89.95% combined (statements 7281 / 7922, branches 3474 / 4034 = 86.12%); required minimum 80% |
| Acceptance scripts | PR42 adversarial; PR43 integration (89 tests, source `750a801`, clean tree); authorization coverage, authoritative and generic HTTP; business scenarios 6 / 6; JSON / YAML examples; installation |
| Wheel / sdist | Isolated `python -m build` from `git archive`; `twine check --strict` passed for both. Wheel: 43 files; sdist: 195 files; no caches, local configurations or build output. Metadata: `Version: 2.7.0`, the unchanged `Summary`, `Requires-Python: >=3.9`, `Requires-Dist: PyYAML>=6.0` |
| Clean installations | The wheel in new virtual environments on CPython 3.9.25, 3.13.18 and 3.14.6, and the sdist on 3.13.18, each outside the checkout: `granttrace --version` prints `GrantTrace 2.7.0` and `core` loads from `site-packages`; `granttrace demo` exits 0 with BOLA and mass assignment confirmed, rollback verified, the database restored and the server stopped. `scripts/verify_install.py --wheel` passed on the built wheel: versions consistent, 0 PATCH in read-only and external active scans (the external active scan is blocked without state authority), 0 requests for the offline plan |
| Version consistency | `pyproject.toml`, `core.__version__`, CLI, HTML and JSON reports and the HTTP User-Agent say 2.7.0. The Windows build and verification scripts, the Windows workflow's ZIP and artifact names and the packaged README and launcher derive it through `scripts/source_version.py`; the publishing workflow's manual choices include v2.7.0 |
| Windows x64 portable | Built from `9fc560c` (clean tree) in run 42918318200 on Windows Server 2025 with Python 3.14.5 and PyInstaller 6.22.3: `GrantTrace-v2.7.0-Windows-x64.zip`, 10,747,513 bytes, SHA256 `a05d6288b85577e6e4bee1a12c9910c8922e564cfa0cf475f96e180832bc1a90`. `scripts/verify_windows_portable.py` passed: extraction to paths with spaces and Chinese characters outside the checkout, no Python on the child PATH, `--version` and `--help`, active and read-only demos, an offline YAML plan with 0 requests, `Start-Demo.bat`, the loopback port closed and no package process left. The artifact host was not reachable from this environment, so the ZIP was not downloaded and rehashed here, and no one double-clicked it on a clean Windows machine |
| 2.7.0 detectors | Read-only POST, role matrix and sensitive-field checks are covered by `tests/test_v27_hardening.py`, including real HTTP to a loopback server. VAmPI and crAPI were not re-run for this candidate; the read-only GET/HEAD decisions are unchanged (a 200,000-endpoint differential against 2.6.0 found no difference) |
| Secrets | A pattern scan of all 194 tracked files found no keys, tokens or JWTs; the only match is a dummy private-key marker in a redaction test. GitHub secret scanning is not enabled for the repository |
| Documentation | Relative links, anchors and links to this repository: 0 problems. `SECURITY.md` describes when a read-only POST is sent; release-specific pages updated in #90 |

Local candidate hashes, built from `750a801` in the container:

```text
8efe69a82a953310156424bfb2451f6bee842d2e4655445f25daacddba9fe303  granttrace-2.7.0-py3-none-any.whl
2c72b227652da135275c17036f58232e051efa53f325aa24ca7ea60c7f183b92  granttrace-2.7.0.tar.gz
```

The publishing workflow builds the uploaded distributions from the tag. The
Release's Windows ZIP and `SHA256SUMS.txt` come from the Windows workflow run on
the release commit itself; their hashes differ from the build above because the
build records its source commit.

Still to do: CI on the release commit, then the tag, the GitHub Release with the
Windows assets, PyPI publishing and the post-release checks in the
[release checklist](docs/release-checklist.md), including a clean Windows machine.

## v2.6.0 pre-release acceptance - 2026-11-08

Status: **accepted for release; v2.6.0 is not published.** Release candidate:
commit `96255c3` (head of PR #87: main `2ce7093` plus documentation and package
metadata only); the commit after it adds only this record. PRs #78 to #87 merged
after the [first preparation round](#v260-release-preparation-first-round---2026-11-08).
PR #84 (2.7.0 features) is not part of this release.

Environment: Linux x86_64 container; CPython **3.13.18** for coverage, linting,
acceptance scripts and the build, plus CPython **3.9.25** and **3.14.6**; PyYAML
**6.0.3**, pytest **9.2.0** (**8.4.2** on 3.9), coverage **7.17.2**, Ruff
**0.17.4**, Mypy **2.4.1**, build **1.6.1**, Twine **7.0.0**, setuptools
**84.2.1**, wheel **0.48.0**; Docker **29.9.2** for crAPI. The Windows package was
built and checked by the GitHub-hosted `windows-2025` runner; no Windows host was
used locally.

| Check | Result |
|---|---|
| CI on the candidate | 9 of 9 passed: Ruff, Mypy, tests on 3.9 / 3.12 / 3.14, runtime dependency audit, Windows x64 portable, Analyze Python, CodeQL |
| Full regression suite | 1249 passed and 2336 subtests passed on CPython 3.13.18 and 3.14.6; 1249 passed on 3.9.25; full unittest passed |
| Branch-aware coverage | 89.77% combined (statements 6821 / 7436, branches 3219 / 3748 = 85.89%); required minimum 80% |
| Acceptance scripts | PR42 adversarial; PR43 integration (89 tests, pinned method hashes, source `96255c3`, clean tree); authorization coverage, authoritative and generic HTTP; business scenarios 6 / 6; JSON / YAML examples |
| Wheel / sdist | Isolated `python -m build`; `twine check --strict` passed for both. Wheel: 43 files, no caches or tests. Sdist: 191 files including `CODE_OF_CONDUCT.md`, `examples/` and the case-study helpers, and no local configurations, build output or caches. Metadata: `Version: 2.6.0`, the new `Summary`, `Requires-Python: >=3.9`, `Requires-Dist: PyYAML>=6.0` |
| Clean installations | The wheel in new virtual environments on CPython 3.9.25, 3.13.18 and 3.14.6, and the sdist on 3.13.18, each outside the checkout: `granttrace --version` prints `GrantTrace 2.6.0` and `core` loads from `site-packages`; `granttrace demo` exits 0 with BOLA and mass assignment confirmed, 100% conclusive coverage, 21 requests, rollback verified, the database restored and the server stopped. `scripts/verify_install.py --wheel` passed on the built wheel: versions consistent, 0 PATCH in read-only and external active scans, 0 requests for the offline plan |
| README development flow | `python mock_server/server.py` and a scan with `config.example.json`: exit 0, BOLA confirmed, 11 requests |
| Version consistency | `pyproject.toml`, `core.__version__`, CLI, HTML and JSON reports, the schema fetcher's User-Agent, the Windows launcher and README, the Windows build and verification scripts, and the publishing workflow's choices all say 2.6.0. PyPI's latest is 2.5.3; there is no `v2.6.0` tag or Release yet |
| Windows x64 portable | Built from `96255c3` (clean tree) in [run 42484093708](https://github.com/ysc070528/granttrace/actions/runs/42484093708) on Windows Server 2025 with Python 3.14.5 and PyInstaller 6.22.3: `GrantTrace-v2.6.0-Windows-x64.zip`, 10,722,272 bytes, SHA256 `1fd1b032f4c18ec8bf8ed7b72d1ae3c57f55d672d7201c0a972bcd4947bac8b2`. `scripts/verify_windows_portable.py` passed: extraction to paths with spaces and Chinese characters outside the checkout, no Python on the child PATH, `--version` and `--help`, active and read-only demos, an offline YAML plan with 0 requests, `Start-Demo.bat`, the loopback port closed and no package process left. The artifact host was not reachable from this environment, so the ZIP was not downloaded and rehashed here, and no one double-clicked it on a clean Windows machine |
| VAmPI regression | Vulnerable and secure modes, standard and field-rule scans: every verdict and SARIF result matches the [case study](docs/case-studies/vampi.md); 14 requests per scan |
| crAPI regression | Standard and field-rule scans: every verdict and SARIF result matches the [case study](docs/case-studies/crapi.md); 43 requests per scan; the gateway log shows GrantTrace sent only GET |
| Secrets | A pattern scan of all 190 tracked files found no keys, tokens or JWTs; the only match is a dummy private-key marker in a redaction test. Example configurations use placeholders; the crAPI helper contains crAPI's own published lab administrator login. GitHub secret scanning is not enabled for the repository |
| Documentation | Relative links, anchors and links to this repository: 0 problems. Capability statements corrected in #87 |

Local candidate hashes, built from `96255c3` in the container:

```text
29914dbab1236e2c40b8c2a96e5200178b02d12268c0ca70c5dbb612f657145a  granttrace-2.6.0-py3-none-any.whl
697cfb8872f5c98b2fef02d5ae7ac1ea5101df1fdf7f2f2d44c269dbe6fb3baa  granttrace-2.6.0.tar.gz
```

The publishing workflow builds the uploaded distributions from the tag. The
Release's Windows ZIP and `SHA256SUMS.txt` come from the Windows workflow run on
the release commit itself; their hashes differ from the candidate above because
the build records its source commit.

PR #87 merged as `4a37525`, identical to `c110ac4`. A later PR changed only the
Code of Conduct's reporting contact and this paragraph; no code, test or
package metadata changed after the acceptance.

Still to do: CI on the release commit, then the tag, the GitHub Release with the
Windows assets, PyPI publishing and the post-release checks in the
[release checklist](docs/release-checklist.md), including a clean Windows machine.

## v2.6.0 release preparation, first round - 2026-11-08

Status: **first round, superseded by the
[pre-release acceptance](#v260-pre-release-acceptance---2026-11-08) above.** On 2026-11-08 the
latest [GitHub Release](https://github.com/ysc070528/granttrace/releases/latest)
and the latest [PyPI](https://pypi.org/project/granttrace/) version were both
2.5.3. The checks below ran on release commit `c359eb1` (branch
`release/v2.6.0`, based on main `8090cc7`, which includes PRs #55 to #77); the
commit after it adds only this record. The release preparation changes versions,
documentation and the example reports, and makes the remote `$ref` fetcher's
User-Agent follow the runtime version instead of a hard-coded 2.5.3.

Local environment: Linux x86_64 container; CPython **3.13.18** for coverage,
linting, acceptance scripts and the build, plus CPython **3.9.25** and
**3.14.6**; PyYAML **6.0.3**, pytest **9.2.0**, coverage **7.17.2**, Ruff
**0.17.4**, Mypy **2.4.1**, build **1.6.1**, Twine **7.0.0**, setuptools
**84.2.1**, wheel **0.48.0**. No Windows host was used.

| Check | This preparation |
|---|---|
| Full regression suite | 1228 passed and 2294 subtests passed on CPython 3.13.18 and 3.14.6; 1228 passed on 3.9.25; full unittest passed |
| Branch-aware coverage | 89.66% combined (statements 91.66%, branches 3172 / 3702 = 85.68%) on CPython 3.13.18; required minimum 80% |
| Mypy / Ruff | Passed; no Mypy issues in 32 source files |
| Acceptance scripts | PR42 adversarial, PR43 integration (pinned method hashes) and authorization coverage (authoritative and generic HTTP) passed |
| Business scenarios | 6/6 matched; zero fixture false positives, false negatives or inconclusive results |
| JSON / YAML examples | Read-only JSON (exit 0) and active JSON/YAML (exit 2: external PATCH checks stay `INCONCLUSIVE` before any write) passed; full mock database restored; conclusive coverage 60% |
| Generated examples | Regenerated from the built-in demo with CPython 3.14.6; declare 2.6.0; 2 confirmed, 100% conclusive coverage, rollback verified |
| Wheel / sdist | `python -m build --no-isolation` and `twine check --strict` passed for both; the wheel has 43 files including the three demo assets and the `core/config_validation` package, and no caches, tests or `dist` files; metadata `Version: 2.6.0`, `Requires-Python: >=3.9`, `Requires-Dist: PyYAML>=6.0`; the sdist has 176 files including `examples/` |
| Fresh wheel installation | `scripts/verify_install.py --wheel` passed outside the checkout: package, runtime, CLI, HTML, JSON and User-Agent versions agree at 2.6.0; the installed demo confirmed BOLA and mass assignment with verified rollback and full restoration; read-only scans sent 0 PATCH; the external active scan was blocked without state authority |
| README public links | GitHub and PyPI links returned HTTP 200; the shields.io badges and the Actions badge could not be reached from this environment's network and were not checked |
| Windows x64 portable | Pending: built and smoke-tested by the release PR's Windows workflow; a manual double-click on a clean Windows machine is still needed |
| Release-commit CI / CodeQL | Pending on the release PR |
| Tag, GitHub Release, PyPI 2.6.0 installation | Pending after merge; maintainers create the tag and the Release, and publishing runs from it |

Local candidate hashes, built from `c359eb1` in the container:

```text
2ab9c9e2f9bae91afcdec858d3b753285a44d49f5447d9b89c465d8a72c18b07  granttrace-2.6.0-py3-none-any.whl
ee7393cc2c8eb445200b8c3471baaadf93b847400e3306633fae8139a4a8f885  granttrace-2.6.0.tar.gz
```

The publishing workflow builds the uploaded distributions from the tag, so
public PyPI files are verified against PyPI metadata and a fresh
`pip install granttrace==2.6.0` after publication, not against these local
candidates.

## v2.5.3 post-release verification

Evidence checked on **2026-10-22**. Current status: **v2.5.3 is published;
fresh PyPI installation, official Windows ZIP SHA256 verification, manual portable
launch and report checks, and PATH isolation have passed on the documented Windows
host. Clean-machine Windows acceptance and public PyPI wheel/sdist hash verification
remain pending**. See the [actual acceptance record](#v253-发布后验收记录2026-10-22)
for the completed checks and their limits.

The official [GitHub Release](https://github.com/ysc070528/granttrace/releases/tag/v2.5.3)
was published on **2026-10-15 at 05:36:07 UTC** and is neither a draft nor a
prerelease. The `v2.5.3` tag resolves to release commit
[7bedc423a1a83a0bc8cef06c81c59b5c4df88751](https://github.com/ysc070528/granttrace/commit/7bedc423a1a83a0bc8cef06c81c59b5c4df88751).
All four workflow runs below report that exact `head_sha`; results from the
earlier `8021ef2` baseline or local preparation are not substituted for them.

| Check | Verified result and evidence |
|---|---|
| Release-commit CI | [CI run 38422683309](https://github.com/ysc070528/granttrace/actions/runs/38422683309): completed / success on 2026-10-13; Python 3.9 / 3.12 / 3.14, Ruff, Mypy and runtime dependency audit jobs all passed. Each Python job logged 634 tests; Python 3.12 logged 86.49% branch-aware coverage against the 80% gate. |
| Release-commit CodeQL | [CodeQL run 38422683479](https://github.com/ysc070528/granttrace/actions/runs/38422683479): completed / success on 2026-10-13; the Analyze Python job passed. This records workflow completion, not an assertion about the repository's complete alert inventory. |
| Release-commit Windows portable | [Windows run 38422683196](https://github.com/ysc070528/granttrace/actions/runs/38422683196): completed / success on 2026-10-13; Windows x64 portable build and extracted-ZIP automated verification passed on windows-2025, with `source_tree_dirty: false`. |
| PyPI publication workflow | [Publish to PyPI run 38687665680](https://github.com/ysc070528/granttrace/actions/runs/38687665680): completed / success on 2026-10-15, triggered by the Release publication. Both Build and validate distributions and Publish distributions with OIDC passed; logs record wheel/sdist upload to PyPI for [2.5.3](https://pypi.org/project/granttrace/2.5.3/). |

CI includes business scenarios, JSON/YAML scans and restoration, and a fresh
external virtual environment installation of a wheel built from the checkout.
That pre-release local-wheel check does not verify a post-release installation
from PyPI. The publishing workflow validates distribution metadata, strict Twine
checks and hashes across its build/upload jobs; it does not install the published
package from PyPI.

Windows automation extracts its built ZIP outside the checkout into paths with
spaces and Chinese characters, clears Python environment/PATH dependencies and
checks CLI, demos, launcher execution and cleanup. Browser opening is suppressed
and the launcher pause is acknowledged via stdin. Its success covers that CI
artifact, not a later public Release download, human double-click, visual browser
inspection or a clean machine.

The public Release lists [GrantTrace-v2.5.3-Windows-x64.zip](https://github.com/ysc070528/granttrace/releases/download/v2.5.3/GrantTrace-v2.5.3-Windows-x64.zip)
and [SHA256SUMS.txt](https://github.com/ysc070528/granttrace/releases/download/v2.5.3/SHA256SUMS.txt),
both uploaded on 2026-10-20. The initial post-release metadata check did not
download those public assets or recompute their hashes. The subsequent
[2026-10-22 acceptance record](#v253-发布后验收记录2026-10-22) confirms that the official
Windows ZIP's calculated SHA256 matched the official checksum. Local preparation
hashes and workflow-internal hash checks cannot certify public downloads.

### Post-release acceptance summary

The summary below reflects the existing 2026-10-22 actual acceptance record.
This documentation correction adds no new installation or runtime acceptance.

| Acceptance item | Status and evidence |
|---|---|
| Fresh PyPI installation | **Passed** in an independent new venv from public PyPI with `granttrace==2.5.3`; version, help, packaged Demo, HTML/JSON reports, rollback, database restoration and local service shutdown were recorded. |
| Official Windows ZIP SHA256 | **Passed**: the downloaded official ZIP's actual SHA256 matched the official checksum. The record does not separately establish comparison with GitHub asset digests. |
| Manual Windows portable launch and report inspection | **Passed** on the current Windows host: extracted the official ZIP, ran `Start-Demo.bat`, generated reports and opened the HTML report. The record does not specify a double-click in a path containing spaces or Chinese characters. |
| PATH isolation | **Passed** on Windows 10 Home China with the session PATH restricted to `%SystemRoot%\System32;%SystemRoot%`: version, Demo, rollback, database restoration and local service shutdown succeeded. This is not clean-machine acceptance. |
| Public PyPI wheel/sdist integrity | **Pending**: download the published wheel/sdist and compare calculated SHA256 with the public PyPI JSON metadata. Publishing-job hashes and a successful PyPI installation do not establish this check. |
| Clean-machine Windows acceptance | **Pending**: test the public portable package on a fresh Windows device without an existing Python/development environment and record the tested OS and results. PATH isolation on the current host does not satisfy this requirement. |

## v2.5.3 release preparation - 2026-10-13

Historical snapshot as of **2026-10-13**. The publication state and pending items
below describe that preparation date; the post-release section above records
the completed release gates and the acceptance work still outstanding.

Status: **local validation passed; v2.5.3 is not published**. The reviewed main
baseline is [8021ef208a9f5883894e8fb63e397c4eb9040070](https://github.com/ysc070528/granttrace/commit/8021ef208a9f5883894e8fb63e397c4eb9040070),
which includes merged [PR #33](https://github.com/ysc070528/granttrace/pull/33)
and [PR #34](https://github.com/ysc070528/granttrace/pull/34). Version and release
documentation changes are uncommitted. This preparation changes no detector,
core logic or API behavior.

Local environment: Windows 11 x64 `10.0.26200`, standard CPython **3.14.5**,
PyYAML **6.0.3**, pytest **9.1.1**, coverage **7.16.2**, Ruff **0.16.10**,
Mypy **2.4.0**, build **1.6.1**, Twine **7.0.0**, setuptools **84.0.0**,
wheel **0.48.0**. Portable builds use CPython **3.14.5** and PyInstaller
**6.22.3**, with the pins in `packaging/windows/requirements-build.txt`.

| Check | This preparation |
|---|---|
| Full regression suite | 634 passed, 1176 subtests passed on CPython 3.14.5; 142.51 seconds |
| Branch-aware coverage | 86.49% on CPython 3.14.5; required minimum 80% |
| Mypy / Ruff | Passed; no Mypy issues in 19 source files |
| Business scenarios | 6/6 passed; zero fixture false positives, false negatives or inconclusive results |
| JSON / YAML examples | Read-only JSON and active JSON/YAML passed; full mock database restored; conclusive coverage 60% / 100% |
| Generated examples | Regenerated against the bundled loopback mock with version 2.5.3 |
| Wheel / sdist | Build and `twine check --strict` passed; package metadata and contents checked |
| Fresh wheel installation | Passed in a new external venv using the local wheelhouse; package/runtime/CLI/HTML/JSON/User-Agent versions agree at 2.5.3 |
| Windows x64 portable | Built and extracted-ZIP smoke passed under space and Chinese paths; ZIP, checksum and build/smoke JSON hashes agree |
| README public links | All actual public links returned HTTP 200; main raw PNG validated; latest Release currently resolves to v2.5.2 |
| Final release-commit CI / CodeQL / Windows | Needs completion after commit / push / review |
| PyPI 2.5.3 installation | Needs completion after publication; PyPI currently exposes 2.5.2 and returns 404 for 2.5.3 |
| Manual Windows double-click / clean machine / browser inspection | Needs completion; automated smoke does not cover these checks |

Evidence for this run is saved locally under `dist/v2.5.3-release-prep/`,
`dist/v2.5.3-distributions/` and `dist/v2.5.3-windows/`. These ignored local
outputs are release candidates from the modified worktree, not final public
Release assets. Build JSON records `source_tree_dirty: true` for this preparation.

Fresh wheel installation verified packaged demo resources, active recovery,
full database restoration, local server shutdown, read-only zero PATCH and
JSON/YAML offline plans with zero requests. Windows validation used a reduced
PATH without Python, cleared Python environment variables and suppressed browser
opening; the launcher pause was acknowledged via stdin. These are automated
checks on the documented host, not clean-machine or manual desktop validation.

Local test commands used for this preparation:

```powershell
.\.venv\Scripts\python.exe -m coverage run --data-file=dist/v2.5.3-release-prep/.coverage -m pytest --junitxml=dist/v2.5.3-release-prep/regression.xml
.\.venv\Scripts\python.exe -m coverage report --data-file=dist/v2.5.3-release-prep/.coverage
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m mypy
.\.venv\Scripts\python.exe scripts/verify_business_scenarios.py
.\.venv\Scripts\python.exe scripts/verify_examples.py --update-examples
.\.venv\Scripts\python.exe -m build --no-isolation --outdir dist/v2.5.3-distributions
.\.venv\Scripts\python.exe -m twine check --strict dist/v2.5.3-distributions/granttrace-2.5.3-py3-none-any.whl dist/v2.5.3-distributions/granttrace-2.5.3.tar.gz
.\.venv\Scripts\python.exe scripts/verify_install.py --wheel dist/v2.5.3-distributions/granttrace-2.5.3-py3-none-any.whl --wheelhouse dist/windows-wheelhouse --output dist/v2.5.3-release-prep/install-verification.json
```

Windows build/smoke commands are in [Windows portable](docs/windows-portable.md).
This preparation used `--output-dir dist/v2.5.3-windows` for the builder, with
the verifier's `--zip` and `--output` pointing to that same directory.

The merged baseline has successful [CI](https://github.com/ysc070528/granttrace/actions/runs/37877528925),
[CodeQL](https://github.com/ysc070528/granttrace/actions/runs/37877528892)
and [Windows portable](https://github.com/ysc070528/granttrace/actions/runs/37877528884).
Its Python 3.9 / 3.12 / 3.14 jobs passed; the Python 3.12 log records **634 tests**
and **86.49%** branch-aware coverage. These results apply to `8021ef2`, whose
package version was 2.5.2, and do not verify the upcoming release commit.

The four Actions workflows were reviewed. CI retains the supported Python
matrix, the 80% coverage gate, Mypy, Ruff, runtime dependency auditing, business
fixtures, JSON/YAML scans and external fresh installation. Windows artifact
paths and the publishing workflow's version selection are synchronized to
v2.5.3. The publishing workflow was not dispatched. It publishes only from an
official stable Release and checks tag, source and distribution metadata, but
does not itself require successful CI: maintainers must check the final SHA
before creating a tag.

### SHA256 verification

Local distribution hashes are recorded in
`dist/v2.5.3-distributions/SHA256SUMS.txt`. The Windows builder separately writes
`dist/v2.5.3-windows/SHA256SUMS.txt`; its ZIP hash must match the build and smoke
JSON evidence. Verify the exact files intended for upload:

```powershell
Get-FileHash -Algorithm SHA256 dist/v2.5.3-distributions/granttrace-2.5.3-py3-none-any.whl
Get-FileHash -Algorithm SHA256 dist/v2.5.3-distributions/granttrace-2.5.3.tar.gz
Get-FileHash -Algorithm SHA256 dist/v2.5.3-windows/GrantTrace-v2.5.3-Windows-x64.zip
Get-Content dist/v2.5.3-distributions/SHA256SUMS.txt
Get-Content dist/v2.5.3-windows/SHA256SUMS.txt
```

After final CI builds and upload, download each public asset again and compare
its calculated SHA256 with that Release's checksum file and GitHub asset digest
when supplied. Verify PyPI wheel/sdist hashes against PyPI JSON metadata and
perform a fresh `pip install granttrace==2.5.3` outside the source checkout.
Those public-asset and PyPI installation checks remain pending until publication;
local candidate hashes cannot certify subsequently rebuilt assets.

## Historical v2.5.2 published release snapshot

Published snapshot: [v2.5.2](https://github.com/ysc070528/granttrace/releases/tag/v2.5.2)
([PyPI](https://pypi.org/project/granttrace/2.5.2/)).
Release source: [cab16fd](https://github.com/ysc070528/granttrace/commit/cab16fdce4a7771c8036ca4f0614e6384f7bec3d).
Evidence checked on 2026-10-05.

| Check | Result |
|---|---|
| Python | 3.9 / 3.12 / 3.14 passed |
| Full regression suite | 560 tests passed |
| Branch-aware coverage | 85.27% on Python 3.12; required minimum 80% |
| Mypy / Ruff | Passed |
| Business scenarios | 6/6 passed |
| JSON / YAML examples and fresh installation | Passed |
| Runtime dependency audit / CodeQL | Passed |
| Windows x64 portable | Built and smoke-tested |
| Wheel / sdist | Build and `twine check --strict` passed |

The built-in active Demo confirmed one BOLA / IDOR fixture and one Mass Assignment
fixture. Recovery was verified, the mock database was restored, and the local
server stopped. The read-only Demo sent no PATCH requests.

Evidence: [CI](https://github.com/ysc070528/granttrace/actions/runs/37286320226),
[CodeQL](https://github.com/ysc070528/granttrace/actions/runs/37286320202),
[Windows portable](https://github.com/ysc070528/granttrace/actions/runs/37286320166),
and [distribution build / publishing](https://github.com/ysc070528/granttrace/actions/runs/37287898227).
CI results are associated with the commit recorded by each workflow run.

## Safety verification

- The default audit mode is read-only: documented `GET`/`HEAD` operations require `READ` evidence or explicit operator authorization, and writes against external CLI targets are refused (`unverified_state_authority`).
- Active PATCH tests run only in the built-in disposable `granttrace demo` (or controlled internal harnesses with authoritative state observation), requiring explicit opt-in and an operation allowlist.
- Active tests save the original state and use independent GET readback.
- Restoration is attempted when needed and the observed restored state is verified.
- Unverified recovery or asynchronous outcomes halt subsequent writes.

See [SECURITY.md](SECURITY.md) for authorization, network boundaries and report handling.

## Known limitations

- The Windows portable executable is unsigned and may trigger SmartScreen.
- Automated launcher validation covers process execution and exit status; manual
  UI behavior and every clean-machine Windows configuration are outside its scope.
- macOS / Linux standalone binaries are not currently distributed.
- Restoration does not provide transactional rollback or cover concurrent changes
  and state outside the configured readback.
- Results apply to the documented fixtures and environments; they do not guarantee
  behavior or authorization correctness for arbitrary third-party APIs.

## Reproducible checks

From a checkout with the development dependencies installed:

```bash
python -m unittest discover -s tests
python -m mypy
python -m ruff check .
python scripts/verify_business_scenarios.py
python scripts/verify_examples.py
python scripts/verify_install.py
```

For branch-aware coverage, use `python -m coverage run -m unittest discover -s tests`
followed by `python -m coverage report`. The configured minimum is 80%.
Windows build and smoke commands are documented in
[Windows portable](docs/windows-portable.md); release steps are in the
[release checklist](docs/release-checklist.md).


## v2.5.3 发布后验收记录（2026-10-22）

### 已通过

- [x] 在独立 Python 虚拟环境中从 PyPI 安装 granttrace==2.5.3。
- [x] `granttrace --version` 正确显示 v2.5.3。
- [x] `granttrace --help` 正常显示帮助信息。
- [x] 内置 Demo 成功运行，生成 HTML 和 JSON 报告。
- [x] 内置 Demo 的回滚验证、模拟数据库恢复及本地服务关闭均返回成功。
- [x] 官方 Windows x64 ZIP 的实际 SHA256 与官方校验值一致。
- [x] 从官方 Windows ZIP 解压并运行 `Start-Demo.bat`。
- [x] 便携包 Demo 成功生成报告，HTML 报告可以正常打开。

### 验收边界

- 上述结果来自当前 Windows 环境的实际测试。
- 内置 Demo 的确认结果属于预设模拟场景。
- 全新 Windows 环境下的独立安装验收仍需单独确认。


### PATH 隔离测试

- [x] 在 Windows 10 Home China 环境中，将当前 PowerShell 会话的 PATH 临时限制为 `%SystemRoot%\System32;%SystemRoot%` 后，便携版 `granttrace.exe --version` 正确输出 `GrantTrace 2.5.3`。
- [x] 在相同 PATH 限制下运行 `granttrace.exe demo`，Demo 成功完成。
- [x] 验证结果：`Rollback verified: yes`、`Mock database restored: yes`、`Local server stopped: yes`。

验收边界：本项为当前 Windows 环境下的 PATH 隔离测试，不等同于全新 Windows 设备上的独立安装验收。


### Windows USB cross-computer acceptance (2026-10-23)

#### Passed

- [x] Copied the Windows x64 portable package to a USB drive.
- [x] Ran `Start-Demo.bat` on a second Windows computer.
- [x] The built-in Demo completed successfully.
- [x] The HTML report was generated and opened automatically in the default browser.
- [x] The JSON report was generated successfully.
- [x] Both reports were saved to the USB drive.
- [x] No manual command-line input was required.

#### Scope and limitations

- This acceptance covers the built-in local Demo, not a real API security audit.
- Windows x64 portable execution was verified on a second computer.
- Other operating systems have not been verified by this test.
