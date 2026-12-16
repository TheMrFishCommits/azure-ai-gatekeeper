# Azure AI Gatekeeper for Windows Terminal Servers

A local Windows proxy that lets AI harnesses which only accept an API key (Claude Code, Codex, Cline, Roo Code, OpenCode, Aider, Cursor, the OpenAI/Anthropic/Azure/Gemini SDKs) call an **Azure AI Gateway**—the dedicated [Azure AI Gateway](https://ai.gateway.azure.com/) resource or **Azure API Management (APIM)**—that requires **both a per-user Microsoft Entra ID token and an API key**. It is built for **multi-user Windows session hosts (RDSH / AVD)**, where every user shares the same loopback interface.

## Why This Approach?

1. **AI harnesses speak static API keys, not Microsoft Entra ID.**
   Enterprise gateways commonly require two credentials on every call: a gateway API/subscription key (`Ocp-Apim-Subscription-Key` / `api-key`) **and** a short-lived, per-user Entra ID token (`Authorization: Bearer`) for identity, quota and audit. Most harnesses have a single API-key field, and many put that key in `Authorization: Bearer`, colliding with the token header. A local proxy moves the harness's key into the header the gateway expects and adds the user's token, so harnesses work unmodified.

2. **A plain `localhost` proxy is not enough on a multi-user host.**
   On Windows, `127.0.0.1` and `::1` are shared by all sessions. One proxy with one sign-in would give every user the same identity; one proxy per user on separate ports still has to check who is connecting.

3. **Why a `LocalSystem` service plus per-user agents?**
   - **One URL for everyone (`http://127.0.0.1:4000`).** No per-user ports to distribute.
   - **The caller is identified by Windows, not by anything the caller sends.** For each loopback connection the service asks Windows which process owns the client socket (`GetExtendedTcpTable`) and which user that process runs as (`TokenUser`). Looking up other users' processes is why the service runs as `LocalSystem`.
   - **Sign-in stays in the user's session.** Silent Windows SSO, browser sign-in and the per-user encrypted token cache only work in an interactive session. Each user runs an unprivileged agent; the service asks that user's agent for a token over a per-user named pipe whose two ends check each other's identity.
   - **Small privileged footprint.** MSAL and the tray icon live in the agent. The service runs from its own virtual environment that contains this package and no third-party packages.

Read [Security model and known limits](#security-model-and-known-limits) before deploying: the design has limits that an administrator should know.

## Documentation

- **[End-User Quick Start](docs/USER_QUICKSTART.md)** — for session-host users.
- **[Architecture](docs/ARCHITECTURE.md)** — components, trust boundaries, threat table, file and permission layout.
- **[Edge cases](docs/EDGE_CASES.md)** — unusual and hostile situations, what happens in each, and the code and tests behind it.
- **[Flows](docs/FLOWS_AND_HOW_IT_WORKS.md)** — sequence diagrams for sign-in, header remapping, streaming and token refresh.
- **[Automated Checks](SECURITY_SCAN_REPORT.md)** — what CI verifies and what it does not.

---

## Installation (administrators)

### Prerequisites

1. **Python 3.11 or newer, installed machine-wide** in a folder only administrators can change, for example `winget install Python.Python.3.13 --scope machine` (installs under `C:\Program Files`). A per-user Python, the Microsoft Store alias, or a Python under a folder that standard users can write to (such as a folder created directly under `C:\`) is refused.
2. **NSSM (`nssm.exe`)**, the service wrapper. The installer never downloads it. Obtain it from a source you trust, verify it, and either put it on `PATH` in an administrator-only folder, place it at `tools\nssm.exe` in the release folder, or pass `-NssmExe`. Pass `-NssmSha256 <hash>` to make the installer refuse any other file; the SHA-256 of the file that is used is always printed.
3. **The release package, unpacked into a folder only administrators can write to** (for example a new folder under `C:\Program Files`). The installer refuses to run from a folder that other accounts can modify, because the files in it end up running as `SYSTEM`. The package must contain the wheel in `dist\`; from a source checkout build it first with `python -m build --wheel`.
4. Network access to a Python package index for the agent's dependencies, **or** a folder of pre-downloaded wheels passed with `-WheelhouseDir` (see below).

### Install

Double-click **`Install-Windows.cmd`** (it asks for elevation), or run unattended from an elevated prompt:

```powershell
.\scripts\Install-AzureAIGatekeeper.ps1 `
  -UpstreamBaseUrl "https://your-ai-gateway.azure-api.net" `
  -TenantId "<tenant-guid>" `
  -ClientId "<public-client-app-guid>" `
  -Scope "api://<gateway-app-guid>/AI.Access" `
  -ApiKeyHeaderMode both `
  -NssmSha256 "<sha256-of-your-nssm.exe>" `
  -NonInteractive
```

The scripts run under Windows PowerShell 5.1 and PowerShell 7. The installer checks all inputs before it changes anything — the files it will use, the program and data folders, and the configuration that will be in use (a new one, or an existing one that is kept, is checked with the validator inside the package wheel) — then:

1. **Prints what it will use**: the absolute path and version of Python, the path and SHA-256 of `nssm.exe`, the wheel and the lock file with their SHA-256. Python candidates it refused are listed with the reason.
2. **Creates the program folder** `C:\Program Files\AzureAIGatekeeper` (owner Administrators; SYSTEM and Administrators full control; Users read and execute) containing:
   - `venv-service\` — virtual environment for the service: this package only, no `pip`, no third-party packages.
   - `venv-agent\` — virtual environment for the per-user agents: this package plus the dependencies pinned in [`requirements/agent.txt`](requirements/agent.txt), installed with `pip --require-hashes --only-binary :all:`.
   - `bin\nssm.exe` — a private copy of the NSSM binary that was checked.
   - `Check-MyProxy.cmd`, `Uninstall-Windows.cmd` and `scripts\` — helper copies that do not depend on the release folder.
   - `config-path.txt` — the path of `config.toml`, which `Check-MyProxy.cmd` passes to the command line as `--config`.
3. **Creates and locks the data folder** `C:\ProgramData\AzureAIGatekeeper`. The owner is set to Administrators and the whole access list is *replaced* (not merged), on the folder and on everything already in it:

   | Path | SYSTEM, Administrators | Users |
   | --- | --- | --- |
   | `C:\ProgramData\AzureAIGatekeeper\` | full control | pass through only (no listing, no writing) |
   | `…\config.toml` | full control | read (the per-user agent and CLI read this file) |
   | `…\logs\` and anything else | full control | none |

   Each change is verified by reading the result back; any failure, and any junction or link in the folder, aborts the installation with a message.

   Because the folder is re-owned and re-permissioned, the installer only accepts a data folder that does not exist yet, is empty, or carries the marker file `.azure-ai-gatekeeper-data` written by an earlier installation (the default folder of a release that did not write the marker is accepted as well; `-AdoptExistingDataDir` accepts another such folder on request). A drive root, a top-level folder, the Windows folder, a Program Files folder, `C:\ProgramData` itself, the profiles folder, a user profile folder and the program folder are always refused, and so are a path that contains `%` (environment variable references are not expanded) and a folder that lies below a junction or link. An existing data folder whose owner is not SYSTEM, Administrators or TrustedInstaller is not taken over: it is renamed to `<name>.untrusted-<time>`, the installer says so, and a new folder is created.
4. **Writes `config.toml`** as UTF-8 without a byte-order mark and loads it with the installed package to confirm it parses. An existing `config.toml` is kept only if the folder was already protected; one that other accounts could have written is moved aside (`config.toml.untrusted-<time>`) and replaced. A new configuration requires all four settings and an `https://` gateway URL; no placeholder values are written. An existing configuration that the new version would refuse (for example an `http://` gateway URL or `verify_tls = false`) stops the installer before the previous installation is touched, with a message that says what to edit.
5. **Registers the `AzureAIGatekeeper` service** (LocalSystem, automatic start) through NSSM, running `venv-service\Scripts\python.exe -I -m azure_ai_gatekeeper --config <config> service`. `-I` is Python's isolated mode: environment variables, the per-user site-packages folder and the working directory do not affect what is imported.
6. **Registers the `AzureAIGatekeeper-UserAgent` logon task** (group Users, least privilege, one instance per session) running `venv-agent\Scripts\pythonw.exe -I -m azure_ai_gatekeeper --config <config> agent`.
7. **Starts the service and checks** `http://127.0.0.1:<port>/_proxy/health`, where `<port>` is the `listen_port` of the configuration in use. If the service does not answer, the installer fails.

Running the installer again replaces the program folder (stopping the service and running agents first) and keeps a protected configuration.

Other parameters: `-InstallDir`, `-ProgramDataDir`, `-AdoptExistingDataDir`, `-PythonExe`, `-NssmExe`, `-WheelPath`, `-ListenPort`, `-ServiceName`, `-TaskName`. `-ListenPort` applies to a newly written configuration; when an existing configuration is kept, its `listen_port` is used. `listen_port = 0` is refused in both cases, because the service would get a different port at every start. If you change `-InstallDir`, give users the path of `Check-MyProxy.cmd` in that folder. With a custom `-ProgramDataDir`, `Check-MyProxy.cmd` and the logon task use that folder's `config.toml`; pass the same `-ProgramDataDir` to `scripts\uninstall.ps1 -Purge`.

**How "only administrators can change it" is decided.** For an executable, its folder and every parent folder up to the drive root, the installer requires: a local fixed drive; no junction or symbolic link; owner SYSTEM, Administrators or TrustedInstaller; and no access entry that lets any other account write to, delete, replace, re-permission or take ownership of the file or its folder (for parent folders: delete or rename children, or re-permission). A candidate that fails is not executed.

**Offline installation.** On a connected machine with the same Python version, run `python -m pip download --require-hashes --only-binary :all: -r requirements\agent.txt -d wheelhouse`, copy the folder across, and pass `-WheelhouseDir <folder>`. Hashes are enforced either way.

**The dependency lock file** is generated from the optional dependencies in `pyproject.toml`:

```
pip-compile --extra agent --extra broker --extra tray --generate-hashes --strip-extras --output-file requirements/agent.txt pyproject.toml
```

### For End Users (no admin rights needed)

1. Log on to Windows—the per-user agent starts automatically (tray icon if enabled).
2. Run **`C:\Program Files\AzureAIGatekeeper\Check-MyProxy.cmd`** (or right-click the tray icon → **Sign in to Microsoft**) to verify or sign in.
3. Point the AI harness at **`http://127.0.0.1:4000`** with its gateway API key.

---

## Microsoft Entra ID App Registration Prerequisites

1. In **Entra Admin Center** -> **App registrations** -> **New registration** (e.g. `Azure AI Gateway Local Proxy`).
2. **Authentication** -> **Add a platform** -> **Mobile and desktop applications**:
   - Redirect URI 1: `http://localhost` (Browser OAuth2 PKCE)
   - Redirect URI 2: `ms-appx-web://microsoft.aad.brokerplugin/<YOUR_CLIENT_ID>` (Windows WAM silent SSO)
3. **API permissions**: add the delegated scope validated by your Azure AI Gateway's Entra ID auth policy (e.g. `api://<gateway-app-id>/AI.Access` or your gateway's configured audience/scope) and grant admin consent if required.

---

## Header Remapping Behavior

The proxy extracts the harness-supplied API key and sends it alongside the user's Entra ID token:

| Harness Sends | Proxy Sends to Azure AI Gateway |
| --- | --- |
| `Authorization: Bearer <KEY>` (OpenAI/Codex/Cline) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |
| `x-api-key: <KEY>` (Claude Code/Anthropic) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |
| `api-key: <KEY>` (Azure OpenAI) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |
| `Ocp-Apim-Subscription-Key: <KEY>` (APIM / AI Gateway) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |
| `x-goog-api-key: <KEY>` or `?key=<KEY>` (Gemini) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |

*(Adjust `headers.upstream_api_key_headers` in `config.toml` if your gateway expects only one of `Ocp-Apim-Subscription-Key` or `api-key`, or a custom header.)*

---

## Uninstall

Run **`Uninstall-Windows.cmd`** (from the program folder or the release folder), or `scripts\uninstall.ps1` from an elevated PowerShell. The script prints what it removed and what it kept.

| | Default | With `-Purge` |
| --- | --- | --- |
| Logon task (agent autostart for **all** users; it is the only autostart entry the product creates) | removed | removed |
| Running agent processes of all users | stopped | stopped |
| Windows service | stopped and deleted | stopped and deleted |
| Program folder (both virtual environments, `nssm.exe` copy, helper scripts) | removed | removed |
| Data folder (`config.toml`, service logs) | **kept** | removed, if it carries the installer's marker file |
| Per-user token caches (`%LOCALAPPDATA%\AzureAIGatekeeper` in every profile on the machine) | **kept** | removed |

```powershell
.\scripts\uninstall.ps1          # default: keeps configuration, logs and token caches
.\scripts\uninstall.ps1 -Purge   # also removes them
```

`-Purge` deletes the data folder only if it carries the marker file the installer writes (`.azure-ai-gatekeeper-data`), is owned by SYSTEM, Administrators or TrustedInstaller, and is not a drive root, a top-level folder, a system location, a link or a folder below a link, and its path contains no `%`. A folder that fails this check (for example the data folder of a release that did not write the marker) is left in place and reported; inspect it and delete it manually.

Not removed in either mode, because an administrator on this machine cannot reach them or they do not belong to this product:

- token caches in profiles that are not present on the machine at the time (roaming or container-based profiles that are not attached), and caches in a custom `auth.cache_dir`;
- cache folders that are junctions or links, or files in a cache folder that this product did not create (reported, left in place);
- sign-in state held by Windows (the account broker) and by Microsoft Entra ID. Deleting a token cache does not revoke tokens already issued; revoke sessions in Entra ID if that is required;
- packages that releases before the virtual-environment layout installed into a machine-wide Python (`python -m pip uninstall azure-ai-gatekeeper`), and Python and NSSM themselves.

---

## Security model and known limits

This section describes the design as implemented. It is not a guarantee, and the multi-user behaviour has not been validated by an independent test on a production session host.

**What the design relies on**

- **Caller identity comes from Windows.** The service accepts loopback connections only, binds its port exclusively, and maps each connection to the owning process and that process's user. A request is served with a token only from *that* user's agent. If the lookup fails, the request is refused. This lookup is the single control separating users; there is no second factor such as a per-user secret.
- **The service-to-agent pipe is per user.** The pipe's access list admits SYSTEM and that user; the service verifies that the pipe is served by a process of the expected user before sending anything, and connects in a way that does not let the agent act as SYSTEM. The agent serves only SYSTEM and its own user.
- **Tokens are acquired and cached only in the user's agent**, in a cache encrypted with Windows DPAPI for that user. The service does not store tokens, but every user's token and API key pass through the service process on each request.
- **Connections are limited before anything is read from them.** Beyond `max_connections` (all users together) a new connection is closed as it is accepted; beyond `max_connections_per_user` it is answered with 429 and closed at once, so idle connections over the limit do not hold a worker.
- **Requests are filtered before a token is requested**: loopback `Host` header, refusal of browser-originated requests (`Origin` / `Sec-Fetch-Site`), no `.`/`..` path segments, a per-user limit on requests in progress (`max_requests_per_user`, 429) inside the global limit (`max_concurrent_requests`, 503), a request-body size cap, and timeouts on client, agent and upstream I/O.
- **One request, one response.** A request answered without reading its declared body closes the connection, and a gateway response that fails after its headers were passed on ends with a dropped connection rather than a second response in the same stream.
- **Upstream is HTTPS with certificate verification**; `http://` gateways and `verify_tls = false` are refused at start-up.
- **The configuration is trusted only if administrators control it.** The installer sets the permissions described above, and the service, agent and CLI refuse a `config.toml` (or CA bundle) that another account could modify or replace.
- **The privileged code path is kept small and pinned.** The service runs from a virtual environment with no third-party packages, in Python's isolated mode, from a folder only administrators can change. Agent dependencies are installed from a lock file with hashes.
- **Logs** record user, SID, method, path without query string, status and timing; a redaction filter masks token- and key-shaped values on every log handler.

**Known limits**

- **Any process running as a user gets that user's token-backed access.** The proxy cannot tell the user's harness from other software the user runs. A harness still needs a valid gateway API key.
- **Other users can affect availability, not identity.** A user can pre-create another user's pipe name before that user's agent starts; the service detects the mismatch and refuses, but the affected user cannot use the proxy until the squatting process is gone. The connection, request and body limits bound, but do not remove, one user's ability to load the shared service: a user can still hold up to `max_requests_per_user` of the shared request slots and `max_connections_per_user` connections.
- **Clients do not authenticate the proxy.** Harnesses send their API key to whatever listens on the configured port. While the service is stopped or restarting, another local process could listen there and receive API keys (not Entra tokens). Keep the service running and monitor it.
- **`/_proxy/health` is unauthenticated** and returns the version and the gateway URL to any local caller.
- **The service runs as LocalSystem and parses HTTP from every local user** using Python's standard-library HTTP server. A defect in that code path would be a defect in a SYSTEM process.
- **The trusted base is larger than this repository**: the machine-wide Python installation, `nssm.exe` (the installer checks its location and, if you supply one, its hash; it does not vouch for the binary), Windows, and the package index or wheelhouse for the agent environment (hash-pinned).
- **The agent's caller check has one inference.** A standard-user agent cannot open the service's process to identify it. The caller is treated as the service when the pipe carries the built-in access list (SYSTEM and the user only), opening the calling process was refused with access-denied, and Windows reports session 0 for the client of that pipe connection. Any other combination is refused. The accepting case runs in CI with the installed service and an agent under a standard user account; the refusing cases are covered by unit tests with one account.
- **A backward system-clock step can cause refusals for long-running clients until the clock catches up.** The check that guards against a reused process ID compares the start time of the calling process with the timestamp Windows keeps for the connection's client socket (its bind time); both are wall-clock values.
- **DPAPI protects the token cache from other users, not from the same user.** Any process running as the user can read that user's cache, and can ask the agent for a token directly.
- **Sign-out and uninstall delete local caches only**; they do not revoke tokens or sign the user out of Windows account state.
- **Permissions are set at install time.** An administrator who later loosens them, or who installs with a custom `-InstallDir` / `-ProgramDataDir`, is responsible for the result; the start-up check covers the configuration file and its folder, not the program folder.
- **Verification gaps** are listed in [Automated Checks](SECURITY_SCAN_REPORT.md) and in [Edge cases](docs/EDGE_CASES.md#what-has-been-run-for-real-and-what-has-not). CI installs, runs and uninstalls the product on a hosted runner. Two standard users' agents sign in with the device code flow to a stand-in sign-in service, and their requests through the installed service carry each user's own token, including streaming, the refresh after a 401, the silent refresh of an expired token, and a refused refresh token followed by `azure-ai-gatekeeper login`. A second job logs a standard user on through Remote Desktop and checks that the logon task starts the agent, with its tray icon, in that session. Another keeps two standard users' Remote Desktop sessions active at the same time, signs both in from inside their sessions, checks that requests from each session carry only that user's token, and disconnects and reconnects one session. A further job upgrades from 0.1.0. Not exercised: a real Microsoft Entra ID tenant and gateway, broker and browser sign-in, the tray menu's sign-in, a console logon, and more than two interactive users at the same time.

Report suspected vulnerabilities privately to the maintainers rather than in a public issue.

---

## Development: tests and checks

```powershell
$env:PYTHONPATH = ".\src"
python -m unittest discover -s .\tests -v
python -m bandit -r .\src --severity-level all --confidence-level all
python -m ruff check .\src .\tests
python -m mypy .\src\azure_ai_gatekeeper
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\tests\Test-InstallHelpers.ps1
```

CI additionally builds the wheel, installs it into clean environments the way the installer does, runs the tests against the installed package, installs the lock file with `--require-hashes`, runs `pip-audit` on it, and parses every PowerShell script under Windows PowerShell 5.1 and PowerShell 7. See [Automated Checks](SECURITY_SCAN_REPORT.md).
