# GrantTrace 3.0.0 Windows portable

[中文](windows-portable.zh-CN.md) · [Back to the README](../README.md)

The distribution file is `GrantTrace-v3.0.0-Windows-x64.zip`. Extract the
whole ZIP and double-click `Start-Demo.bat` to run the built-in demo; no
Python installation or PATH change is needed. The program reports
`GrantTrace 3.0.0` and includes the commands `init`, `validate`, `plan`,
`scan`, `diff` and `demo`, English HTML reports by default
(`--report-lang zh-CN` for Chinese), the read-only classification (`WRITE` /
`READ` / `UNKNOWN`), caller credential isolation, offline report comparison
with `granttrace.exe diff` and the optional CI security gate (`--fail-on-*`);
see [comparing two scans](advanced.md#comparing-two-scans-granttrace-diff),
[the CI security gate](ci-gate.md) and the [changelog](../CHANGELOG.md).
Windows 10 / 11 (64-bit) is recommended. The launcher opens the HTML report
and prints its exact path; reports are saved under
`granttrace-demo/session-*/run-*/` in the extracted folder, in a new folder for
every run.

Download the Windows ZIP and `SHA256SUMS.txt` that the official
[latest release](https://github.com/ysc070528/granttrace/releases/latest) page
actually offers, and check the ZIP against the recorded hash with
`Get-FileHash -Algorithm SHA256` before extracting and running it. The build
workflow below only uploads an Actions artifact; it does not change tags or
releases or upload to PyPI. Maintainers take the release attachments from the
artifact of the release commit and check them before uploading.

To test your own API, open a terminal in the extracted folder and run
`granttrace.exe init --spec your-openapi.yaml config.local.json`, then follow
the [configuration guide](configuration.md#first-time-setup).

## Local build

The build environment is fixed at **CPython 3.14.5 / PyInstaller 6.22.3
(Windows x64)**. Use a separate virtual environment, run from the repository
root, and check the Python version after creating the environment. The build is
a PyInstaller one-folder build with UPX off; the ZIP contains the executable,
its dependencies, the demo assets and the launcher, and keeps the extracted
folder structure at run time.

```powershell
py -3.14 -m venv dist/windows-build-env
.\dist\windows-build-env\Scripts\python.exe --version
.\dist\windows-build-env\Scripts\python.exe -m pip install -r packaging/windows/requirements-build.txt
.\dist\windows-build-env\Scripts\python.exe -m pip install --no-build-isolation --no-deps .
.\dist\windows-build-env\Scripts\python.exe scripts/build_windows_portable.py
$version = .\dist\windows-build-env\Scripts\python.exe scripts/source_version.py
.\dist\windows-build-env\Scripts\python.exe scripts/verify_windows_portable.py --zip "dist/GrantTrace-v$version-Windows-x64.zip" --output dist/windows-portable-verification.json
```

The version is declared only in `pyproject.toml` and `granttrace/_version.py`,
and the two must match. `scripts/source_version.py` reads and compares them;
the build and verification scripts, the ZIP and artifact names of the CI
workflow, and the version shown by the packaged `README.txt` and
`Start-Demo.bat` all come from it, so a version bump needs no other edits.

The deliverables are:

- `dist/GrantTrace-v<version>-Windows-x64.zip`
- `dist/SHA256SUMS.txt`: the SHA-256 of the ZIP.
- `dist/windows-portable-build.json`: the source commit, tool versions, and
  EXE / ZIP sizes and hashes.
- `dist/windows-portable-verification.json`: the actual verification results,
  for maintainers to review.

Verification uses the program extracted from the ZIP: `--version` prints
`GrantTrace 3.0.0`, `--help` works, the built-in demo writes HTML / JSON
reports, stops its local server and fully restores its data; `diff` compares
two demo reports, the gate returns exit codes 0, 1, 2 and 3 as its conditions
say, and workflow command markers from reports are escaped in the output.
After every rebuild, maintainers should still double-click `Start-Demo.bat` by
hand in a folder whose path contains spaces and Chinese characters, and check
that it finishes and the report opens. The automatic verification extracts the
ZIP outside the repository into a path with spaces and Chinese characters and
starts the program from an empty folder; the child process PATH keeps only the
Windows system folders, and Python / virtual environment variables are
cleared. It also checks that the read-only demo sends no PATCH, that an offline
YAML plan (`granttrace.exe plan`) sends 0 requests, that a separate TCP port is
closed and that no packaged process is left running. CI sets
`GRANTTRACE_DEMO_NO_OPEN=1` to avoid opening a browser; a normal double-click
still opens the HTML. The launcher's pause is kept; the automatic verification
only simulates a key press on standard input, and never hides the program or
turns off security software.

## GitHub Actions build artifact and independent acceptance

1. Open the **GrantTrace Windows portable** workflow (`windows-package.yml`)
   from the PR checks or the repository's Actions, check that the run belongs
   to the expected commit SHA, and wait until it succeeds.
2. Download the **GrantTrace-v<version>-Windows-x64** artifact, unpack the
   outer artifact ZIP, and take out the inner
   `GrantTrace-v<version>-Windows-x64.zip`, `SHA256SUMS.txt` and the
   verification JSON.
3. Check the distribution ZIP against `SHA256SUMS.txt` with
   `Get-FileHash -Algorithm SHA256`, read the verification JSON, and extract the
   whole ZIP into a new test folder.
4. On a Windows x64 machine without Python, double-click `Start-Demo.bat` and
   check the version, the report, the server shutdown and the data restore;
   record the operating system, the commit and the result.

These steps verify the build artifact; they do not replace release
attachments that are already published.

Build and acceptance results are recorded in
[VERIFICATION.md](../VERIFICATION.md). Releases from 2.6.0 on were prepared on
Linux without a local Windows build; the portable package is built and checked
by the Windows x64 portable CI on the release commit, and the release
attachments come from that run's artifact. The automatic smoke test suppresses
the browser with `GRANTTRACE_DEMO_NO_OPEN=1` and confirms the launcher's pause
through standard input; it is not a manual double-click, a visual browser check
or a test on a clean Windows installation. The historical verification of the
default launcher from PR #29 is kept in the
[verification history](history/release-verification-history.md). Later
commits must be checked against their own HEAD, using the matching artifact and
build / verification JSON.

## Recorded acceptance and limits

- **v2.8.0 release commit (2026-12-02):** the official
  `GrantTrace-v2.8.0-Windows-x64.zip` passed the complete
  `scripts/verify_windows_portable.py` check on Windows Server 2025 CI and on a
  local Windows x64 host: extracted outside the repository into a folder with
  spaces and Chinese characters, with Python removed from the child process
  `PATH`, the active and `--read-only` demo, the offline YAML plan, the `diff`
  security gate (exit codes 0/1/2/3), workflow command escaping and
  `Start-Demo.bat` all passed with no process left behind; see
  [VERIFICATION.md](../VERIFICATION.md#v280-release-and-post-release-verification---2026-12-02).
- **Historical manual double-click and PATH isolation (v2.5.3, 2026-10-22):**
  according to the [post-release acceptance record](../VERIFICATION.md#v253-发布后验收记录2026-10-22),
  the official Windows ZIP matched its published SHA256; `Start-Demo.bat` run
  from that ZIP wrote and opened the HTML report, and on Windows 10 Home China,
  with the session PATH limited to `%SystemRoot%\System32;%SystemRoot%`, the
  version output, the demo run, rollback verification, mock database restore
  and local server shutdown all passed.
- **Limit:** a manual double-click test on a freshly installed Windows machine
  that never had a development environment is still recommended after a major
  distribution change; a local PATH isolation test is not the same as a clean
  machine.

The EXE is not signed, so SmartScreen or security software may warn after the
download; no product is guaranteed to be free of false positives. Download only
from the official GitHub release and check `SHA256SUMS.txt`; do not turn off or
bypass security software.
