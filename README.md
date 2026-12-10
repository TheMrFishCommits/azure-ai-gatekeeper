# Azure AI Gatekeeper for Windows Terminal Servers

A local Windows model proxy that lets **any AI harness** (Claude Code, Codex, Cline, Roo Code, OpenCode, Aider, Cursor, OpenAI/Anthropic/Azure/Gemini SDKs) authenticate through **Azure AI Gateway (APIM)** requiring **both a per-user Microsoft Entra ID JWT and an API key**—with strict **kernel-enforced per-user isolation on multi-user Windows Terminal Servers (RDSH / AVD)**.

## Documentation

- **[End-User Quick Start](docs/USER_QUICKSTART.md)** — 2-step guide for Terminal Server users.
- **[Software Architecture Document](docs/ARCHITECTURE.md)** — Component topology, trust boundaries, threat model, Win32 primitives, and filesystem ACLs (with diagrams).
- **[Flows & How It Works](docs/FLOWS_AND_HOW_IT_WORKS.md)** — Step-by-step sequence & flow diagrams for multi-user isolation, Microsoft login, header remapping, SSE streaming, 401 refresh, and attack prevention.
- **[Security Scan Report](SECURITY_SCAN_REPORT.md)** — Bandit SAST, Ruff security/lint, Mypy type check, PowerShell audit, and test results.

---

## Super-Simple Windows Setup

### For IT Administrators (One-Time Server Install)

1. Ensure **Python 3.11+** is installed machine-wide (`winget install Python.Python.3.13 --scope machine`).
2. Extract the release ZIP (e.g. to `C:\Tools\azure-ai-gatekeeper\`).
3. **Double-click `Install-Windows.cmd`** (auto-elevates UAC and walks you through everything):
   - Installs the package & Microsoft auth dependencies (`msal[broker]`, `pystray`, `Pillow`).
   - Prompts for your **Azure AI Gateway URL**, **Entra Tenant ID**, **Client ID**, and **API Scope**, writing `C:\ProgramData\AzureAIGatekeeper\config.toml` with locked NTFS ACLs (`SYSTEM`/`Administrators` full, `Users` read-only).
   - Installs & starts the **`AzureAIGatekeeper`** `LocalSystem` Windows Service (automatically uses NSSM if present, or native `pywin32` otherwise).
   - Registers the **`AzureAIGatekeeper-UserAgent`** logon task (`BUILTIN\Users`, `MultipleInstances=Parallel`) so every RDS/AVD user session automatically gets its own unprivileged tray auth agent.
   - Verifies `http://127.0.0.1:4000/_proxy/health`.

> **Unattended / SCCM / Intune / GPO install:**
> ```powershell
> .\scripts\Install-AzureAIGatekeeper.ps1 `
>   -UpstreamBaseUrl "https://your-ai-gateway.azure-api.net" `
>   -TenantId "<tenant-guid>" `
>   -ClientId "<public-client-app-guid>" `
>   -Scope "api://<gateway-app-guid>/AI.Access" `
>   -ApiKeyHeaderMode both `
>   -NonInteractive
> ```

### For End Users (Zero Admin Required)

1. Log in to Windows—the **Azure AI Gatekeeper** tray icon starts automatically.
2. Double-click **`Check-MyProxy.cmd`** (or right-click the tray icon -> **Sign in to Microsoft**) to verify or sign in.
3. Point any AI harness at **`http://127.0.0.1:4000`** with its normal APIM API key.

---

## Microsoft Entra ID App Registration Prerequisites

1. In **Entra Admin Center** -> **App registrations** -> **New registration** (e.g. `Azure AI Gateway Local Proxy`).
2. **Authentication** -> **Add a platform** -> **Mobile and desktop applications**:
   - Redirect URI 1: `http://localhost` (Browser OAuth2 PKCE)
   - Redirect URI 2: `ms-appx-web://microsoft.aad.brokerplugin/<YOUR_CLIENT_ID>` (Windows WAM silent SSO)
3. **API permissions**: add the delegated scope validated by your Azure AI Gateway APIM `validate-azure-ad-token` policy (e.g. `api://<gateway-app-id>/AI.Access`) and grant admin consent if required.

---

## Header Remapping Behavior

The proxy **always** extracts the harness-supplied API key and remaps it alongside the user's Entra ID JWT:

| Harness Sends | Proxy Sends to Azure AI Gateway |
| --- | --- |
| `Authorization: Bearer <KEY>` (OpenAI/Codex/Cline) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |
| `x-api-key: <KEY>` (Claude Code/Anthropic) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |
| `api-key: <KEY>` (Azure OpenAI) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |
| `Ocp-Apim-Subscription-Key: <KEY>` (APIM) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |
| `x-goog-api-key: <KEY>` or `?key=<KEY>` (Gemini) | `Ocp-Apim-Subscription-Key: <KEY>` + `api-key: <KEY>` + `Authorization: Bearer <Entra JWT>` |

*(Adjust `headers.upstream_api_key_headers` in `config.toml` if your APIM policy expects only one of `Ocp-Apim-Subscription-Key` or `api-key`.)*

---

## Uninstall

Double-click **`Uninstall-Windows.cmd`** (or run `.\scripts\uninstall.ps1` from an elevated PowerShell).

## Running Tests & Code Scanners

```powershell
$env:PYTHONPATH = ".\src"
python -m unittest discover -s .\tests -v
python -m bandit -r .\src
python -m ruff check .\src .\tests
python -m mypy .\src\azure_ai_gatekeeper
```
