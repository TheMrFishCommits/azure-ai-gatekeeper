# Automated Checks

This page lists the checks that run automatically for this repository and, just as
important, what they do **not** cover. It deliberately contains no tool versions, dates,
finding counts or test counts: those belong to an individual CI run, and the run log is the
only authoritative record of them. Every statement below can be checked against
[`.github/workflows/ci.yml`](.github/workflows/ci.yml).

All jobs run on `windows-latest`.

## What CI runs

| Check | CI step | Scope | What a pass means |
| --- | --- | --- | --- |
| PowerShell syntax, Windows PowerShell 5.1 | *Parse every script with Windows PowerShell 5.1* | every `*.ps1` in the repository | The scripts parse in the shell that `Install-Windows.cmd` starts. Syntax only. |
| PowerShell syntax, PowerShell 7 | *Parse every script with PowerShell 7* | every `*.ps1` | The scripts also parse in PowerShell 7. Syntax only. |
| Installer helper self-test | *Installer helper self-test* (run once per shell) | `scripts/Gatekeeper.Common.ps1` via `scripts/tests/Test-InstallHelpers.ps1` | In a temporary folder: the generated config has no byte-order mark and is accepted by Python's `tomllib`; replacing an access list removes pre-existing entries and the result is verified; links are refused; a file in a user-writable location fails the path trust check; a SHA-256 mismatch is refused; cache removal only deletes known files; a data folder is accepted only when new, empty or marked, system locations are refused, and only a marked folder may be purged; the configuration path recorded for `Check-MyProxy.cmd` is read back by a batch file. The configuration check the installer runs before it changes anything is exercised only when the self-test is given a wheel (`-WheelPath`). |
| Bandit | *Bandit* | `src/` | No finding at any severity or confidence in the Python sources. |
| Ruff | *Ruff* | `src/`, `tests/` | No lint finding for the rule sets selected in `pyproject.toml` (includes the flake8-bandit `S` rules). |
| Mypy | *Mypy* | `src/azure_ai_gatekeeper` | No type error with the options in `pyproject.toml`. |
| pip-audit | *pip-audit* | `requirements/agent.txt` | No known vulnerability was published, at the time of the run, for the exact versions pinned for the per-user agent. |
| Build | *Build wheel and sdist* | the package | The wheel and source distribution build. |
| Lock file installs with hashes | *Create agent environment from the lock file* | `requirements/agent.txt` | Every pinned dependency installs with `pip --require-hashes --only-binary :all:` on each Python version in the matrix, `pip check` is clean, and MSAL, the broker runtime and the tray libraries import. |
| Service environment content | *Create service environment* | the built wheel | An environment created the way the installer creates the service environment contains this package and nothing else, and the package starts in it. |
| Tests against the installed wheel | *Run the test suite against the installed wheel* (service and agent environment) | `tests/` | The tests pass against the package as installed from the built wheel (the interpreter runs in isolated mode, so the source tree is not importable). |
| Install, run and uninstall for real | job *End-to-end install, service and agent (real runner)* | `scripts/Install-AzureAIGatekeeper.ps1`, `scripts/install-agent-logon-task.ps1`, `scripts/uninstall.ps1`, the installed service and agent, `Check-MyProxy.cmd`, with the scaffolding in `tests/e2e/` | On the runner: the installer leaves the documented service, folders, access lists and logon task, twice (new configuration, then kept configuration); the LocalSystem service identifies three accounts by SID; it reaches the agent of a standard user and passes on that agent's answer, while accounts without an agent are told so and cannot open that agent's pipe; the `Host`, `Origin` and path gates refuse; the default uninstall and `-Purge` remove and keep what is documented. Made-up identifiers, a stand-in gateway on loopback, no sign-in. The steps, and how the job differs from a real deployment, are listed in [docs/EDGE_CASES.md](docs/EDGE_CASES.md#what-has-been-run-for-real-and-what-has-not). |

## What CI does not cover

- **The installer and uninstaller run on one configuration only**: default folders and
  port, Windows PowerShell 5.1, one Python version, the success path. Their failure paths
  and other parameters are covered by the helper self-test or not at all, and the `.cmd`
  wrappers are not run.
- **The logon trigger never fires.** The logon task's definition is checked, but the agent
  in the install job is started by a separate task with the same command line, for a
  standard user who is not logged on. No interactive session, no tray icon, no Remote
  Desktop.
- **Two accounts, but no forwarded request.** The install job shows which account the
  service takes a caller for, and that one account cannot use or open another account's
  agent. Because nobody signs in, no request reaches the stand-in gateway; forwarding is
  exercised by the unit and integration tests, which run as a single account.
- **Some tests can be skipped by the environment** (for example when IPv6 loopback is not
  available, or when the process runs at low integrity). Check the run log for skips.
- **MSAL sign-in is not exercised.** The tests use a stand-in token provider. CI verifies
  that the locked MSAL packages install and import, and, in the install job, that the
  agent reports a tenant the sign-in service does not know instead of failing to start.
  That is the job's one contact with the sign-in service: an anonymous metadata request
  for a made-up tenant.
- **No secret scanner and no PowerShell static analyser** run in CI. PowerShell scripts
  are syntax-checked and their helpers self-tested, nothing more.
- **CI tools are not version-pinned.** Bandit, Ruff, Mypy, build and pip-audit are installed
  at their current release; the versions used are printed by the *Install scanners and
  build tools* step of each run. The install job pins NSSM by package version and SHA-256;
  the runner image and its Python are whatever the hosted runner provides.
- **pip-audit reflects advisories known on the day of the run** and audits the lock file
  only, not the Python installation or Windows.

## Running the checks locally

From the repository root, in PowerShell:

```powershell
python -m pip install bandit ruff mypy build pip-audit

python -m bandit -r src --severity-level all --confidence-level all
python -m ruff check src tests
$env:MYPYPATH = "src"; python -m mypy src/azure_ai_gatekeeper
python -m pip_audit --require-hashes --disable-pip -r requirements/agent.txt

# Script syntax and helper self-test (safe without administrator rights; temp folder only)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\tests\Test-InstallHelpers.ps1 -PythonExe (Get-Command python.exe).Source

# Build, install the wheel into a clean environment, and test what was installed
python -m build
python -m venv .ci\venv-agent
.ci\venv-agent\Scripts\python.exe -m pip install --require-hashes --only-binary :all: -r requirements\agent.txt
.ci\venv-agent\Scripts\python.exe -m pip install --no-deps --no-index (Get-ChildItem dist\*.whl).FullName
.ci\venv-agent\Scripts\python.exe -I -m unittest discover -s tests -t tests -v
```
