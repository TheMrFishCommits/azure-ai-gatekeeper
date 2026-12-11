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

## What CI does not cover

- **The installer and uninstaller are not executed.** They need administrator rights and
  change services, scheduled tasks and machine-wide folders. Their helper functions are
  tested as described above; the end-to-end flow (service registration through NSSM, the
  logon task, permissions under `C:\ProgramData` and `C:\Program Files`, the health check)
  is only syntax-checked.
- **No multi-user test.** CI runs as a single account. The tests exercise caller
  identification, the named pipe and the proxy with one user; refusal of a *different*
  user is not demonstrated by an automated test.
- **Some tests can be skipped by the environment** (for example when IPv6 loopback is not
  available, or when the process runs at low integrity). Check the run log for skips.
- **MSAL sign-in is not exercised.** The tests use a stand-in token provider. CI verifies
  only that the locked MSAL packages install and import.
- **No secret scanner and no PowerShell static analyser** run in CI. PowerShell scripts
  are syntax-checked and their helpers self-tested, nothing more.
- **CI tools are not version-pinned.** Bandit, Ruff, Mypy, build and pip-audit are installed
  at their current release; the versions used are printed by the *Install scanners and
  build tools* step of each run.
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
