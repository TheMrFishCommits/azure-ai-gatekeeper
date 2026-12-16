# Software Architecture Document — Azure AI Gatekeeper

**Version:** 0.2.0  
**Target Platform:** Windows Server (RDSH / Terminal Server), Azure Virtual Desktop (AVD Multi-Session), Windows 10/11  
**Runtime:** Python 3.11+. The `LocalSystem` service runs from a virtual environment that contains this package only; the unprivileged per-user agents run from a second environment that adds MSAL and the tray libraries.

---

## 1. Purpose & Problem Statement

Many AI coding harnesses and SDKs (Claude Code, Codex, Cline, Roo Code, OpenCode, Aider, OpenAI/Anthropic/Azure SDKs) only accept a single static **API key** and do not support interactive **Microsoft Entra ID** authentication.

Meanwhile, enterprise **Azure AI Gateway** deployments—whether using the dedicated [Azure AI Gateway](https://ai.gateway.azure.com/) resource or **Azure API Management (APIM)**—commonly enforce **two simultaneous credentials** on every request:
1. A **Gateway API / Subscription Key** (`Ocp-Apim-Subscription-Key` and/or `api-key`)
2. A **per-user Microsoft Entra ID JWT** (`Authorization: Bearer <jwt>`) validated by the gateway's Entra ID auth policy (such as `validate-azure-ad-token`) for user attribution, RBAC, quota, and audit logging.

On a single-user workstation, a naive localhost proxy suffices. On a **multi-user Windows Terminal Server**, however, the TCP/IP loopback interface (`127.0.0.1` and `::1`) is **machine-global rather than session-isolated**:
- Two users cannot bind the same localhost port without colliding.
- Even on separate ports, User B can connect to User A's localhost port and silently borrow User A's Entra ID JWT unless the proxy cryptographically or kernel-verifies the calling Windows user.

This system addresses that problem with **no harness modifications**, **one shared localhost URL for every user (`http://127.0.0.1:4000`)**, and **per-user token isolation based on the caller identity that Windows reports for each connection**. The limits of that approach are listed in the README section "Security model and known limits".

---

## 2. High-Level System Architecture

The solution splits responsibilities cleanly across Windows Session boundaries into two cooperating components:

1. **Shared Multi-User Proxy Service (`AzureAIGatekeeper`)** — runs in **Session 0** as `NT AUTHORITY\SYSTEM` from its own virtual environment (`venv-service`), which contains this package and no third-party packages.
2. **Per-User Session Auth Agent (`AzureAIGatekeeper-UserAgent`)** — runs **unprivileged** inside each interactive user's Windows desktop session (Session 1, 2, 3, ...) from a separate virtual environment (`venv-agent`), holding only that user's MSAL session and DPAPI-encrypted token cache.

```mermaid
flowchart TB
    subgraph S2["Windows Session 2 - CONTOSO\\alice (Medium Integrity)"]
        H1["AI Harnesses (Claude Code, Cline, Codex, SDKs)"]
        A1["Alice Session Auth Agent (pythonw.exe + MSAL + Tray)"]
        C1["User DPAPI Token Cache (%LOCALAPPDATA%\\AzureAIGatekeeper)"]
        A1 <--> C1
    end

    subgraph S3["Windows Session 3 - CONTOSO\\bob (Medium Integrity)"]
        H2["AI Harnesses (OpenCode, Aider, Azure SDK)"]
        A2["Bob Session Auth Agent (pythonw.exe + MSAL + Tray)"]
        C2["User DPAPI Token Cache (%LOCALAPPDATA%\\AzureAIGatekeeper)"]
        A2 <--> C2
    end

    subgraph S0["Windows Session 0 - NT AUTHORITY\\SYSTEM (Stdlib-Only Service)"]
        L["Dual-Stack Loopback Listeners (127.0.0.1:4000 and [::1]:4000)"]
        K["Kernel Peer Identity Verifier (GetExtendedTcpTable + OpenProcessToken)"]
        IPC["Mutually-Authenticated Named Pipe Client (SECURITY_ANONYMOUS)"]
        HDR["Universal Harness Header Remapper"]
        STR["HTTP/1.1 Zero-Buffer SSE Streaming Forwarder"]
        CFG["Hardened Config (C:\\ProgramData\\AzureAIGatekeeper\\config.toml)"]

        L --> K --> IPC --> HDR --> STR
        CFG -. "Read-only" .-> L
    end

    subgraph CLOUD["Microsoft Azure Cloud"]
        ENTRA["Microsoft Entra ID (WAM SSO / OAuth2 PKCE)"]
        APIM["Azure AI Gateway (Dedicated AI Gateway or APIM)"]
        LLM["Azure OpenAI / AI Foundry Models"]
        APIM --> LLM
    end

    H1 -- "HTTP + Harness API Key" --> L
    H2 -- "HTTP + Harness API Key" --> L
    IPC <-- "Named Pipe (SDDL: SY + Alice SID)" --> A1
    IPC <-- "Named Pipe (SDDL: SY + Bob SID)" --> A2
    A1 <-- "OAuth2 / WAM Token Acquisition" --> ENTRA
    A2 <-- "OAuth2 / WAM Token Acquisition" --> ENTRA
    STR -- "HTTPS + Bearer User JWT + APIM Key" --> APIM
```

---

## 3. Trust Boundaries & Security Architecture

```mermaid
flowchart LR
    subgraph TB1["Trust Zone 1: User Desktop Session (Unprivileged)"]
        Harness["Harness Process (PID X, User SID U)"]
        Agent["Per-User Auth Agent (User SID U)"]
        Cache["DPAPI File (User-Scoped Key)"]
    end

    subgraph TB2["Trust Zone 2: Windows Kernel"]
        TCP["TCP Table (4-Tuple -> Owning PID)"]
        TOK["Process Security Token (PID -> TokenUser SID)"]
        NPFS["Named Pipe FS (SDDL DACL + Server/Client PID)"]
        DPAPI["CryptProtectData (User Master Key)"]
    end

    subgraph TB3["Trust Zone 3: Session 0 SYSTEM Service"]
        Proxy["AzureAIGatekeeper (Zero 3rd-Party Deps)"]
        Config["ProgramData Config (Admin/SYSTEM Write Only)"]
    end

    subgraph TB4["Trust Zone 4: External Cloud"]
        Entra["Microsoft Entra ID"]
        Gateway["Azure AI Gateway (HTTPS)"]
    end

    Harness -- "Loopback TCP" --> Proxy
    Proxy -- "Verify Caller SID" --> TCP
    TCP --> TOK
    Proxy -- "Connect Anonymous + Verify Server SID" --> NPFS
    NPFS -- "Verify Client is SYSTEM/Self" --> Agent
    Agent -- "Encrypt/Decrypt" --> DPAPI
    DPAPI --> Cache
    Agent -- "Interactive / Silent Auth" --> Entra
    Proxy -- "HTTPS + User JWT + Harness Key" --> Gateway
```

### Security Threat Model & Mitigations

| # | Threat | Attack Vector on Terminal Server | Implemented Control |
| --- | --- | --- | --- |
| T1 | **Cross-user localhost hijacking** | User B connects to `127.0.0.1:4000` hoping to inherit User A's token. | On TCP accept, `GetExtendedTcpTable` (`AF_INET` / `AF_INET6`) matches the `MIB_TCP_STATE_ESTAB` client socket 4-tuple to its owning PID, then `OpenProcessToken(TokenUser)` resolves the exact Windows SID. Fail-closed (`403`). |
| T2 | **Named Pipe squatting** | User B logs in first and pre-creates `\\.\pipe\AzureAIGatekeeper-<ALICE_SID>` to spoof or DoS Alice. | Service calls `GetNamedPipeServerProcessId` after opening the pipe and asserts `server_sid == caller_sid` before sending or trusting any payload, so a squatted pipe cannot supply a token. Agent creates its first pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE`. **Not prevented:** while the name is squatted, Alice's own agent cannot create its pipe, so Alice is denied service until the squatting process is gone. |
| T3 | **SYSTEM privilege escalation via pipe impersonation** | Compromised user agent attempts `ImpersonateNamedPipeClient` on the `SYSTEM` service connection (Potato-class attack). | Service opens every Named Pipe with `SECURITY_SQOS_PRESENT \| SECURITY_ANONYMOUS`, granting the pipe server **zero** impersonation privileges over `SYSTEM`. |
| T4 | **Cross-user or remote pipe snooping** | Another user or remote SMB client attempts to open Alice's Named Pipe. | Protected SDDL DACL `D:P(A;;GA;;;SY)(A;;GA;;;<USER_SID>)`, `PIPE_REJECT_REMOTE_CLIENTS`, and server-side `GetNamedPipeClientProcessId` verification (admitting only `SYSTEM` or `<USER_SID>`). A standard-user agent cannot open the service's process, so the service is recognised by elimination: the pipe carries the built-in access list, the attempt to open the client process failed with access-denied, and `GetNamedPipeClientSessionId` reports session 0 for the pipe connection (a query on the pipe handle that needs no access to the client process). Any other outcome is refused. |
| T5 | **Service-account confusion** | A background Windows service calls `127.0.0.1:4000`. | `reject_system_callers = true` blocks `S-1-5-18` (`SYSTEM`), `S-1-5-19` (`LocalService`), and `S-1-5-20` (`NetworkService`) with `403`. |
| T6 | **Token cache theft on disk** | Another user or backup process reads `%LOCALAPPDATA%\AzureAIGatekeeper\msal_token_cache.dpapi`. | Encrypted with **user-scoped DPAPI** (`CryptProtectData` without `CRYPTPROTECT_LOCAL_MACHINE`) plus tenant/client-bound entropy. Only that Windows user account can decrypt it. |
| T7 | **Proxy config tampering** | Standard user edits `config.toml` to redirect `upstream_base_url` to an attacker server to steal JWTs/keys. | The installer sets the owner of `C:\ProgramData\AzureAIGatekeeper` to `Administrators` and replaces the whole access list of the folder and everything in it (`SYSTEM`/`Administrators` full control; `Users` read `config.toml` only), verifies the result, and aborts on any failure. It does this only to a folder that is new, empty or marked as the product's data folder, never to a drive root, a top-level folder or a system location, and it renames an existing folder with an untrusted owner aside instead of taking it over. A pre-existing `config.toml` that other accounts could write is set aside, not used. At start-up the service, agent and CLI refuse a configuration that a less privileged account could modify or replace. **Limit:** an administrator who later loosens the permissions of the program folder is not detected. |
| T8 | **Secret leakage in logs or diagnostics** | JWTs or API keys printed to log files or `/_proxy/whoami`. | Access logs record only Windows username, SID, HTTP method, path (without query string), status, and latency. `/_proxy/whoami` returns account UPN and expiry seconds only—never tokens or keys. |
| T9 | **Third-party supply-chain risk in SYSTEM** | Vulnerable or substituted third-party code running as `NT AUTHORITY\SYSTEM`. | The service imports only the Python standard library and runs from `venv-service`, which holds this package and nothing else (no `pip`), in isolated mode (`python -I`), from a program folder only administrators can change. MSAL and the tray UI are installed only in `venv-agent`, from a hash-pinned lock file, and run unprivileged. The installer refuses a Python or `nssm.exe` in a location other accounts can change. **Still trusted:** the machine-wide Python installation, `nssm.exe` and Windows. |

---

## 4. Module Breakdown

| Module | Runs In | Responsibility | External Deps |
| --- | --- | --- | --- |
| `src/azure_ai_gatekeeper/config.py` | Service & Agent | Loads and validates TOML config via stdlib `tomllib`; syntax errors, wrong value types and unsafe settings are all reported as one-line configuration refusals. | None |
| `src/azure_ai_gatekeeper/win_security.py` | Service & Agent | Pure `ctypes` x64-safe bindings for `GetExtendedTcpTable` (IPv4 + IPv6), `OpenProcess`, `OpenProcessToken`, `GetTokenInformation(TokenUser)`, `ConvertSidToStringSidW`, `LookupAccountSidW`, `ProcessIdToSessionId`, `GetProcessTimes`, and SDDL descriptors. The TCP table also supplies the client socket's timestamp (its bind time), which is compared with the process start time to detect a reused process ID. | None |
| `src/azure_ai_gatekeeper/pipe_ipc.py` | Service & Agent | Mutually-authenticated Windows Named Pipe server (multi-instance thread pool) and client with 4-byte big-endian length-prefixed JSON framing (supports large JWTs up to 512 KiB). | None |
| `src/azure_ai_gatekeeper/headers.py` | Service | Harness-agnostic API key extraction (OpenAI, Anthropic, Azure OpenAI, APIM, Gemini headers & query params), RFC 9110 hop-by-hop stripping, and APIM + Entra JWT header injection. | None |
| `src/azure_ai_gatekeeper/proxy_service.py` | Service (`SYSTEM`) | Dual-stack (`127.0.0.1` + `::1`) `ThreadingHTTPServer`, per-connection SID binding, concurrency semaphore, zero-buffer SSE streaming (`read1`), corporate HTTPS proxy tunneling, and 1x upstream `401` refresh/claims retry. | None |
| `src/azure_ai_gatekeeper/win_service.py` | Service (optional) | Native `pywin32` `ServiceFramework` wrapper. Not used or installed by the installer, which registers the service through NSSM only. | Optional `pywin32` |
| `src/azure_ai_gatekeeper/dpapi.py` | Agent (User) | Pure `ctypes` user-scoped Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`). | None |
| `src/azure_ai_gatekeeper/msal_auth.py` | Agent (User) | Single-flight MSAL `PublicClientApplication` supporting Windows WAM silent SSO (`msal[broker]`), browser OAuth2 PKCE, and device code flow, backed by `DpapiTokenCache`. | `msal`, optional `msal[broker]` |
| `src/azure_ai_gatekeeper/agent.py` | Agent (User) | Binds `MsalTokenProvider` to `UserNamedPipeServer` and runs optional Windows system tray icon (`Sign in`, `Status`, `Sign out`, `Exit`). | Optional `pystray`, `Pillow` |
| `src/azure_ai_gatekeeper/__main__.py` | CLI | Unified CLI (`service`, `agent`, `status`, `login`, `logout`, `whoami`). | None |

---

## 5. IPC Wire Protocol (Named Pipe)

Communication between the `SYSTEM` proxy service and each user's session agent uses a synchronous length-prefixed JSON protocol over `\\.\pipe\AzureAIGatekeeper-<USER_SID>`:

```text
+-------------------------------+----------------------------------------+
|  uint32 big-endian length (N) |  UTF-8 JSON object payload (N bytes)   |
+-------------------------------+----------------------------------------+
```

Supported actions:

| Action | Request Example | Response Example |
| --- | --- | --- |
| `get_token` | `{"action":"get_token","force_refresh":false,"claims_challenge":null}` | `{"ok":true,"access_token":"eyJ...","expires_at":1790000000,"expires_in":3540,"account":"alice@contoso.com"}` |
| `status` | `{"action":"status"}` | `{"ok":true,"signed_in":true,"account":"alice@contoso.com","token_expires_in_seconds":3540,"login_pending":false,"windows_user":"CONTOSO\\alice","sid":"S-1-5-21-...","session_id":2}` (after a failed device code sign-in also `last_login_error`, `last_login_error_code`) |
| `login` | `{"action":"login"}` | `{"ok":true,"account":"alice@contoso.com","expires_in":3599}`; with `auth_flow = "device_code"` at once `{"ok":true,"pending":true,"message":"To sign in, ...","user_code":"ABCD1234","verification_uri":"https://microsoft.com/devicelogin","expires_in":900}`, after which the CLI polls `status` until `login_pending` is false |
| `logout` | `{"action":"logout"}` | `{"ok":true}` |

---

## 6. Filesystem & NTFS Permission Layout

| Path | Owner / Writers | Readers | Contents |
| --- | --- | --- | --- |
| `C:\Program Files\AzureAIGatekeeper\` (`venv-service`, `venv-agent`, `bin\nssm.exe`, helper scripts) | Owner `Administrators`; writers `SYSTEM`, `Administrators` | `BUILTIN\Users` (read and execute) | The service environment (this package only), the agent environment (this package plus hash-pinned dependencies), the private NSSM copy. |
| `C:\ProgramData\AzureAIGatekeeper\` | Owner `Administrators`; writers `SYSTEM`, `Administrators` | `BUILTIN\Users` may pass through, not list | Data folder. |
| `C:\ProgramData\AzureAIGatekeeper\config.toml` | `SYSTEM`, `Administrators` | `BUILTIN\Users` (read-only) | Non-secret settings: gateway URL, Entra tenant/client/scopes, header rules. UTF-8 without a byte-order mark. |
| `C:\ProgramData\AzureAIGatekeeper\logs\` | `SYSTEM`, `Administrators` | `SYSTEM`, `Administrators` | Rotated NSSM service stdout/stderr logs. Tokens and API keys are not logged on purpose, and a redaction filter masks token- and key-shaped values. |
| `%LOCALAPPDATA%\AzureAIGatekeeper\msal_token_cache.dpapi` | Individual User only | Individual User only | User-scoped DPAPI-encrypted MSAL access/refresh token cache. |

---

## 7. Operational & Scalability Characteristics

- **Dual-stack loopback:** `listen_host` must be `127.0.0.1` (or `localhost`), matching the names the `Host` header check admits. Binds both `127.0.0.1:<port>` and, with `listen_ipv6`, `[::1]:<port>` (`IPV6_V6ONLY=1`) so Node.js/Python harnesses resolving `localhost` to IPv6 incur zero fallback delay.
- **Concurrency:** Bounded via `max_concurrent_requests` (default `256`). Each active LLM stream occupies one lightweight Python thread with a 16 KiB streaming buffer. A global slot stays taken while a request body arrives and while the agent is asked for a token, so `max_requests_per_user` (default `16`, answered with `429 too_many_requests`) keeps one user from occupying most of the slots.
- **Connections:** `max_connections` (default `512`) bounds the open connections, and with them the worker threads, of the whole service; a connection over the limit is closed on the accept loop before a worker is started. `max_connections_per_user` (default `64`) is applied when the connection's owner has been resolved, before anything is read: a connection over it is answered with `429 too_many_connections` and closed immediately. The counters are shared by the IPv4 and the IPv6 listener.
- **Response framing:** A request that is answered without reading its declared body (`/_proxy/health`, `/_proxy/whoami`, the `503` overload answer, and every refusal made before the body is read) closes the connection. If the gateway's response fails, or ends before the length it announced, after the response head was forwarded, the client connection is reset; a second response head is never written.
- **Enterprise TLS & Outbound Proxy:** Python's default `ssl.create_default_context()` automatically loads the Windows Root and Intermediate CA stores (supporting internal enterprise CAs and TLS inspection). Corporate outbound proxies are supported via `proxy.outbound_proxy` or `HTTPS_PROXY`/`HTTP_PROXY` using HTTP `CONNECT` tunnels.
- **Terminal Server Logon Task:** Registered for `BUILTIN\Users` with `MultipleInstances = Parallel` so every concurrent RDS/AVD logon session starts its own agent (`venv-agent\Scripts\pythonw.exe -I -m azure_ai_gatekeeper ... agent`). This task is the only autostart entry; uninstalling removes it for all users.
