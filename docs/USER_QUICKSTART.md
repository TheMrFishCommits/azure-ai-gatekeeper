# End-User Quick Start (Windows Terminal Server)

Everything runs automatically in the background—you only need to sign in to Microsoft once and point your AI tool at `http://127.0.0.1:4000`.

---

## Step 1: Check Your Connection & Sign In (30 seconds)

1. Look for the **Azure AI Gatekeeper** icon in your **Windows System Tray** (bottom-right clock area).
   - Right-click it -> click **Sign in to Microsoft** (if your org uses Windows SSO, you may already be signed in automatically!).
2. **Or** simply double-click **`Check-MyProxy.cmd`**:
   - It automatically starts the tray agent if it isn't running.
   - It confirms the proxy sees **your** Windows login and Microsoft account.
   - Press `Y` if prompted to sign in to Microsoft.

---

## Step 2: Point Any AI Harness at `http://127.0.0.1:4000`

Use **your normal APIM API key**—the proxy handles your Microsoft login token automatically.

### OpenAI-compatible tools (Codex, Cline, Roo Code, OpenCode, Continue, Aider)
- **Base URL:** `http://127.0.0.1:4000/openai/v1` *(use the API path prefix your IT team gave you)*
- **API Key:** `<your-apim-subscription-key>`

PowerShell env vars:
```powershell
$env:OPENAI_BASE_URL = "http://127.0.0.1:4000/openai/v1"
$env:OPENAI_API_KEY  = "<your-apim-subscription-key>"
```

### Claude Code / Anthropic SDK
- **Base URL:** `http://127.0.0.1:4000/anthropic` *(use your APIM Claude path prefix)*
- **API Key:** `<your-apim-subscription-key>`

PowerShell env vars:
```powershell
$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:4000/anthropic"
$env:ANTHROPIC_API_KEY  = "<your-apim-subscription-key>"
```

### Azure OpenAI SDK
```powershell
$env:AZURE_OPENAI_ENDPOINT = "http://127.0.0.1:4000"
$env:AZURE_OPENAI_API_KEY  = "<your-apim-subscription-key>"
```

---

## Common Messages & Quick Fixes

| Message | Fix |
| --- | --- |
| `Microsoft auth agent is not running for your Windows session` | Double-click **`Check-MyProxy.cmd`** (or log off and back on). |
| `No API key was provided by the client harness` | Make sure you pasted your APIM subscription key into the harness's API Key field. |
| `Could not reach http://127.0.0.1:4000` | Ask IT to check that the `AzureAIGatekeeper` Windows Service is running. |
| Want to switch Microsoft accounts or sign out | Right-click the tray icon -> **Sign out**, or run `python -m azure_ai_gatekeeper logout`. |
