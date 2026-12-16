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
| Install, run and uninstall for real | job *End-to-end install, service and agent (real runner)* | `scripts/Install-AzureAIGatekeeper.ps1`, `scripts/install-agent-logon-task.ps1`, `scripts/uninstall.ps1`, the installed service and agent, `Check-MyProxy.cmd`, with the scaffolding in `tests/e2e/` | On the runner: the installer leaves the documented service, folders, access lists and logon task, twice (new configuration, then kept configuration); the LocalSystem service identifies three accounts by SID; it reaches the agent of a standard user and passes on that agent's answer, while accounts without an agent are told so and cannot open that agent's pipe; the `Host`, `Origin` and path gates refuse; the default uninstall and `-Purge` remove and keep what is documented. Then two standard users sign in with the device code flow to a stand-in sign-in service, and requests sent from their own processes through the service reach a stand-in gateway with that user's token and never the other's: every API key style, server-sent events, the refresh after a 401, a restarted agent using its cache, an expired short-lived token replaced silently through the refresh token, a refused refresh token answered at once with 401 `login_required`, nothing forwarded and no device code started by the agent, a `login` whose code expires ending with exit 1, then service restored by `azure-ai-gatekeeper login` (which prints the code to enter) without a restart, and no issued token in any log. Made-up identifiers, stand-ins on loopback, no real tenant. A second job, *End-to-end logon task in a Remote Desktop session (real runner)*, logs a standard user on through Remote Desktop from the runner to itself; Task Scheduler's own events show the logon task started the agent in that session, a process in the session reaches it through the service, its tray icon is in the notification area, and it ends at logoff. Another, *End-to-end two users in Remote Desktop sessions at once, disconnect and reconnect (real runner)*, keeps two standard users' Remote Desktop sessions active at the same time: the logon task starts one agent per session, each user signs in from inside their session, requests from both sessions at once reach the stand-in gateway with that user's token only, and neither session can open the other's pipe; one session is disconnected while a process in it is still served, then reconnected to the same session with the same agent and no second run of the logon task. A further job, *End-to-end upgrade from 0.1.0 (real runner)*, installs 0.1.0 and runs the current installer and uninstaller over it. The steps, and how the job differs from a real deployment, are listed in [docs/EDGE_CASES.md](docs/EDGE_CASES.md#what-has-been-run-for-real-and-what-has-not). |

## What CI does not cover

- **The installer and uninstaller run on one configuration only**: default folders and
  port, Windows PowerShell 5.1, one Python version, the success path, plus the upgrade
  from 0.1.0 and its refusal of a kept configuration the new version would not start
  with. Their other failure paths and parameters are covered by the helper self-test or
  not at all, and the `.cmd` wrappers are not run.
- **Interactive sessions are Remote Desktop sessions to the runner itself, two at most.**
  The logon job logs one user on; the sessions job logs two users on at once, signs both
  in from inside their sessions, and disconnects and reconnects one (an administrator's
  disconnection, not a network failure or an idle limit). To get two connected sessions
  on Windows Server without Remote Desktop Services it disconnects the runner's own
  console session. More than two users, console logons, one user with two sessions and
  the tray menu's sign-in are not exercised.
- **Stand-ins, not Microsoft Entra ID and a real gateway.** The install job's sign-in
  service answers under `login.microsoftonline.us` because the runner's hosts file sends
  that name to loopback, and only the agents trust its certificate (through
  `REQUESTS_CA_BUNDLE`). It approves device codes and refuses refresh tokens as the job
  tells it, and its tokens are not validated by anything. Real sign-in policies,
  Conditional Access, Continuous Access Evaluation and token validation by a gateway are
  not exercised.
- **Some tests can be skipped by the environment** (for example when IPv6 loopback is not
  available, or when the process runs at low integrity). Check the run log for skips.
- **Only MSAL's device code flow is exercised**, against the stand-in. The broker (WAM)
  and browser flows, silent sign-in with the Windows account and sign-in in an
  interactive session are not; the unit tests use a stand-in token provider. The tray
  menu's device code notification is covered by neither
  ([docs/EDGE_CASES.md](docs/EDGE_CASES.md#the-agent-and-the-pipe)).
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
