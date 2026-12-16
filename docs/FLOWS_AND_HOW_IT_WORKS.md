# Flows & How It Works — Azure AI Gatekeeper

This document explains step-by-step how the proxy works on a Windows Terminal Server, with visual diagrams for every runtime flow and security check.

---

## How It Works (Plain-English Summary)

1. **Every user points their AI harness at the exact same address:** `http://127.0.0.1:4000` (or `http://localhost:4000`), giving the harness **only its APIM API key**—just like a normal API-key-only model endpoint.
2. **A single Windows Service (`SYSTEM`) receives the request** and asks the Windows kernel: *"Which local process opened this TCP connection, and which Windows user owns that process?"*
3. **The Windows kernel answers with the caller's exact Windows SID** (e.g., Alice's SID vs Bob's SID). Neither user can spoof or forge this.
4. **The service opens ONLY that user's private Named Pipe**, verifies that the process listening on the pipe truly belongs to that same user, and requests a fresh **Microsoft Entra ID JWT**.
5. **That user's background tray agent** returns a cached Entra ID token (in ~1 ms), refreshes it silently, or pops up Microsoft Sign-In **inside that user's own desktop session**.
6. **The service remaps headers and streams to Azure AI Gateway:**
   - Takes the harness's API key (from `Authorization: Bearer`, `x-api-key`, `api-key`, `Ocp-Apim-Subscription-Key`, or query param) and places it into `Ocp-Apim-Subscription-Key` and `api-key`.
   - Sets `Authorization: Bearer <that user's Entra ID JWT>`.
   - Streams the LLM's SSE token chunks straight back to the harness with zero buffering.

---

## Flow 1: Multi-User Terminal Server Isolation (Alice & Bob Simultaneously)

Two users logged into the same Terminal Server send requests to `http://127.0.0.1:4000` at the exact same time. Each user strictly receives only their own Microsoft Entra ID token.

```mermaid
sequenceDiagram
    autonumber
    participant AliceHarness as "Alice Harness (Session 2, PID 4100)"
    participant BobHarness as "Bob Harness (Session 3, PID 8200)"
    participant Proxy as "AzureAIGatekeeper Service (Session 0, SYSTEM)"
    participant Kernel as "Windows Kernel (TCP Table + Tokens)"
    participant AliceAgent as "Alice Auth Agent (Session 2)"
    participant BobAgent as "Bob Auth Agent (Session 3)"
    participant APIM as "Azure AI Gateway (APIM)"

    par Alice Request
        AliceHarness->>Proxy: POST /openai/v1/chat/completions (Bearer APIM_KEY_A)
        Proxy->>Kernel: GetExtendedTcpTable -> PID 4100 -> OpenProcessToken
        Kernel-->>Proxy: SID = S-1-5-21-...-1001 (CONTOSO\alice)
        Proxy->>AliceAgent: Named Pipe AzureAIGatekeeper-1001 (verify Server SID == Alice)
        AliceAgent-->>Proxy: Entra ID JWT for alice@contoso.com
        Proxy->>APIM: HTTPS POST (Authorization: Bearer JWT_ALICE, api-key: APIM_KEY_A)
        APIM-->>Proxy: 200 OK (SSE token stream)
        Proxy-->>AliceHarness: 200 OK (streamed to Alice)
    and Bob Request
        BobHarness->>Proxy: POST /anthropic/v1/messages (x-api-key: APIM_KEY_B)
        Proxy->>Kernel: GetExtendedTcpTable -> PID 8200 -> OpenProcessToken
        Kernel-->>Proxy: SID = S-1-5-21-...-1002 (CONTOSO\bob)
        Proxy->>BobAgent: Named Pipe AzureAIGatekeeper-1002 (verify Server SID == Bob)
        BobAgent-->>Proxy: Entra ID JWT for bob@contoso.com
        Proxy->>APIM: HTTPS POST (Authorization: Bearer JWT_BOB, api-key: APIM_KEY_B)
        APIM-->>Proxy: 200 OK (SSE token stream)
        Proxy-->>BobHarness: 200 OK (streamed to Bob)
    end
```

---

## Flow 2: First-Time Microsoft Sign-In & Single-Flight Locking

When a user makes their very first AI request (or after signing out), multiple parallel requests from an IDE harness often fire at once. A single-flight lock inside the user's session agent ensures **only one Microsoft login window appears** and all waiting requests share the resulting token.

```mermaid
sequenceDiagram
    autonumber
    participant Req1 as "Harness Request #1"
    participant Req2 as "Harness Request #2 (parallel)"
    participant Proxy as "Proxy Service (SYSTEM)"
    participant Agent as "User Session Agent (MSAL)"
    participant DPAPI as "User DPAPI Cache"
    participant Entra as "Microsoft Entra ID (WAM / Browser PKCE)"

    Req1->>Proxy: POST /v1/chat/completions
    Req2->>Proxy: POST /v1/models
    Proxy->>Agent: get_token (Req #1)
    Proxy->>Agent: get_token (Req #2)

    Note over Agent: Req #1 acquires single-flight lock; Req #2 waits on lock
    Agent->>DPAPI: Load & decrypt msal_token_cache.dpapi
    DPAPI-->>Agent: Cache empty (no account yet)

    alt auth_flow = "auto" and WAM Broker available
        Agent->>Entra: Silent Windows SSO (WAM SINGLE_SIGN_ON_ACCOUNT)
        Entra-->>Agent: Access Token + Refresh Token (no password prompt!)
    else Interactive Login Needed (First MFA or Browser PKCE)
        Agent->>Entra: Open WAM prompt or Browser OAuth2 PKCE (http://localhost)
        Note over Entra: User completes Microsoft Sign-In / MFA in their own desktop session
        Entra-->>Agent: Access Token + Refresh Token
    end

    Agent->>DPAPI: CryptProtectData (user-scoped) -> write cache atomically
    Agent-->>Proxy: Return JWT to Req #1 (releases lock)

    Note over Agent: Req #2 acquires lock -> hits in-memory/DPAPI cache immediately!
    Agent-->>Proxy: Return cached JWT to Req #2 (0 extra popups)
    Proxy-->>Req1: 200 OK
    Proxy-->>Req2: 200 OK
```

---

## Flow 3: Universal AI Harness Header Remapping

Every AI harness puts its API key in a different header (or query parameter). The proxy normalizes all of them into the exact two-credential format Azure AI Gateway expects, while **failing fast with `401`** before touching MSAL if the harness forgot to send an API key.

```mermaid
flowchart LR
    subgraph HARNESSES["Any AI Harness (Client Side)"]
        H1["OpenAI / Codex / Cline / Roo Code / Aider\nAuthorization: Bearer <KEY>"]
        H2["Claude Code / Anthropic SDK\nx-api-key: <KEY>"]
        H3["Azure OpenAI SDK\napi-key: <KEY>"]
        H4["Azure APIM Direct\nOcp-Apim-Subscription-Key: <KEY>"]
        H5["Google Gemini SDK\nx-goog-api-key: <KEY> or ?key=<KEY>"]
    end

    subgraph REMAP["Proxy Header Remapper (headers.py)"]
        EX["1. Extract Harness API Key\n(Header Priority List -> Query Param Fallback)"]
        CHK{"API Key Present?"}
        ERR["Return 401 missing_api_key\n(Does NOT trigger MS login)"]
        STRIP["2. Strip Incoming Auth & Hop-by-Hop Headers\n(Authorization, x-api-key, api-key, Host, Connection)"]
        INJ["3. Inject Upstream Credentials\n+ Rewrite Host to APIM Host"]
    end

    subgraph UPSTREAM["Azure AI Gateway (Dedicated Resource or APIM)"]
        OUT["Authorization: Bearer <User Entra ID JWT>\nOcp-Apim-Subscription-Key: <Harness KEY>\napi-key: <Harness KEY>\nHost: <your-azure-ai-gateway-host>"]
    end

    H1 --> EX
    H2 --> EX
    H3 --> EX
    H4 --> EX
    H5 --> EX
    EX --> CHK
    CHK -- "No (require_api_key=true)" --> ERR
    CHK -- "Yes" --> STRIP --> INJ --> OUT
```

---

## Flow 4: Zero-Buffer SSE Streaming

AI coding harnesses rely on Server-Sent Events (`text/event-stream`) so tokens stream smoothly into the editor. The proxy never buffers the upstream response body: every network read (`resp.read1(16384)`) is immediately flushed to the harness in HTTP/1.1 chunked framing.

```mermaid
sequenceDiagram
    participant Harness as "AI Harness (HTTP/1.1 Client)"
    participant Proxy as "Proxy Service (proxy_service.py)"
    participant APIM as "Azure AI Gateway"

    Harness->>Proxy: POST /openai/v1/chat/completions {"stream": true}
    Proxy->>APIM: HTTPS POST (Bearer User JWT + APIM Key)
    APIM-->>Proxy: 200 OK (Content-Type: text/event-stream, chunked)
    Proxy-->>Harness: 200 OK (Content-Type: text/event-stream, Transfer-Encoding: chunked)

    loop Until EOF from Azure AI Gateway
        APIM-->>Proxy: SSE chunk: data: {"delta":{"content":"Hello"}}
        Note over Proxy: resp.read1(16384) returns immediately on partial chunk
        Proxy-->>Harness: <hex>\r\ndata: {"delta":{"content":"Hello"}}\r\n + flush()
    end

    APIM-->>Proxy: data: [DONE] + stream close
    Proxy-->>Harness: 0\r\n\r\n + flush()
```

---

## Flow 5: Upstream 401 Token Refresh & Conditional Access Claims Challenge

If Azure AI Gateway rejects a token with `401 Unauthorized` (for example, the token expired right on the boundary or Continuous Access Evaluation issued a `claims="..."` challenge), the proxy automatically asks the user's agent to force-refresh once and transparently replays the request. The challenge arrives base64-encoded; the proxy decodes it to the JSON object that MSAL sends to Microsoft Entra ID as the `claims` parameter, and drops a challenge that does not decode to a JSON object (the refresh then happens without claims).

```mermaid
sequenceDiagram
    autonumber
    participant Harness as "AI Harness"
    participant Proxy as "Proxy Service"
    participant Agent as "User Session Agent"
    participant APIM as "Azure AI Gateway"

    Harness->>Proxy: POST /v1/chat/completions (body buffered)
    Proxy->>Agent: get_token (force_refresh=false)
    Agent-->>Proxy: Cached JWT v1
    Proxy->>APIM: HTTPS POST (Bearer JWT v1 + APIM Key)
    APIM-->>Proxy: 401 Unauthorized (WWW-Authenticate: Bearer claims="eyJ...")

    Note over Proxy: retry_on_upstream_401 = true -> decode the base64 claims challenge to JSON
    Proxy->>Agent: get_token (force_refresh=true, claims_challenge='{"access_token":{...}}')
    Agent-->>Proxy: Fresh JWT v2 (refreshed via MSAL)
    Proxy->>APIM: Replay HTTPS POST (Bearer JWT v2 + APIM Key)
    APIM-->>Proxy: 200 OK
    Proxy-->>Harness: 200 OK (transparent to harness!)
```

---

## Flow 6: How Pipe-Squatting & Impersonation Attacks Are Blocked

On a shared Terminal Server, an unprivileged attacker (Bob) might attempt two classic Windows Named Pipe attacks:
1. **Pipe Squatting:** Bob pre-creates `\\.\pipe\AzureAIGatekeeper-<ALICE_SID>` before Alice logs in.
2. **SYSTEM Impersonation:** Bob runs a rogue pipe server and tries `ImpersonateNamedPipeClient` when the `SYSTEM` service connects.

```mermaid
flowchart TD
    A["Alice Harness Connects to 127.0.0.1:4000"] --> B["SYSTEM Service Resolves Caller SID = ALICE_SID"]
    B --> C["Open \\\\.\\pipe\\AzureAIGatekeeper-ALICE_SID\nwith SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS"]
    C --> D["Kernel Blocks Pipe Server from Impersonating SYSTEM\n(Anonymous SQOS = Zero Impersonation Rights)"]
    D --> E["Service Calls GetNamedPipeServerProcessId(hPipe)\n-> OpenProcessToken(TokenUser) -> Server SID"]
    E --> F{"Server SID == ALICE_SID?"}
    F -- "NO (Squatted by Bob!)" --> G["Close Pipe Immediately!\nLog SECURITY ALERT\nReturn 403 pipe_security_violation"]
    F -- "YES (Verified Alice Agent)" --> H["Agent Checks GetNamedPipeClientProcessId\n+ SDDL D:P(A;;GA;;;SY)(A;;GA;;;ALICE_SID)"]
    H --> I["Safe Token Exchange Proceeds"]
```
