# Security & Static Code Analysis Report

**Package:** `azure-ai-gatekeeper` v0.1.0  
**Target Platform:** Windows Server (RDSH / Terminal Server) / AVD / Windows 10/11  
**Python Version Scanned:** Python 3.13.17 (x64 Windows)  
**Scan Date:** 2026-12-10

---

## Executive Summary

All static security scanners, linters, type checks, PowerShell audits, secret checks, and live Windows kernel/IPC/end-to-end tests passed with **zero findings and zero skips**.

| Scanner / Check | Scope | Result | Findings |
| --- | --- | --- | --- |
| **Bandit 1.9.4** (SAST, all severities & confidences, `0` `#nosec` suppressions) | `src/azure_ai_gatekeeper/` (2,500 LOC) | **PASS** | 0 High, 0 Medium, 0 Low |
| **Ruff 0.17.6** (`E, W, F, B, S, UP, SIM, C4` incl. flake8-bandit `S`) | `src/` and `tests/` | **PASS** | 0 errors |
| **Mypy 2.4.1** (`--check-untyped-defs`, `--warn-unused-ignores`) | `src/azure_ai_gatekeeper/` (11 files) | **PASS** | 0 errors |
| **PowerShell AST & Security Audit** (`Parser::ParseFile` + unsafe construct checks) | `scripts/*.ps1` (4 scripts) | **PASS** | 0 parse errors, 0 unsafe constructs |
| **Hardcoded Secret / JWT Scan** (regex scan for AWS/GitHub/OpenAI keys, private keys, JWTs) | `src/`, `scripts/`, `*.cmd`, `config.example.toml` | **PASS** | 0 matches |
| **Automated Test Suite** (live `GetExtendedTcpTable` IPv4+IPv6, live SDDL Named Pipes, DPAPI, SSE streaming, 401 refresh) | `tests/` (20 tests) | **PASS** | 20 passed, 0 failed, 0 skipped |

---

## Findings Remediated During Scan Cycle

1. **Bandit `B310` (Medium — `urllib.request.urlopen` scheme audit) in `__main__.py`:**
   - Replaced `urllib.request.urlopen()` in `_cmd_whoami` with an explicit `http.client.HTTPConnection(host, port, timeout=5)` call. Eliminates `file://` scheme exposure and prevents outbound `HTTP_PROXY` environment variables from intercepting localhost health checks.
2. **Bandit `B110` / Ruff `S110` (Low — silent `try/except/pass`) in `agent.py`, `msal_auth.py`, `pipe_ipc.py`, `proxy_service.py`:**
   - Narrowed exception types (`OSError`, `ValueError`) and added explicit `logger.debug(...)` diagnostics (or `contextlib.suppress(OSError)` for optional `IPV6_V6ONLY`).
3. **Mypy variable-reuse typing in `win_security.py`:**
   - Separated IPv6 TCP row variables (`want_local6`, `want_remote6`, `row6`) from IPv4 variables and removed redundant `# type: ignore` directives.
4. **Ruff hygiene (`UP035`, `UP012`, `C416`, `F401`):**
   - Migrated `Iterable`/`Callable` imports to `collections.abc`, cleaned up unused test imports, and verified zero warnings across `src/` and `tests/`.

---

## Windows Multi-User Security Controls Verified

- **Localhost TCP Peer SID Binding (`win_security.py`):** Verified live on both `127.0.0.1` (IPv4) and `::1` (IPv6) via `GetExtendedTcpTable` -> `MIB_TCP_STATE_ESTAB` -> `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` -> `OpenProcessToken(TOKEN_QUERY)` -> `TokenUser`.
- **Named Pipe Mutual Auth (`pipe_ipc.py`):** Verified live with protected SDDL DACL `D:P(A;;GA;;;SY)(A;;GA;;;<USER_SID>)`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`, `GetNamedPipeServerProcessId`, and `GetNamedPipeClientProcessId`.
- **User-Scoped DPAPI Cache (`dpapi.py`):** Verified live `CryptProtectData` / `CryptUnprotectData` roundtrip and wrong-entropy decryption rejection (`CRYPTPROTECT_LOCAL_MACHINE` disabled).
- **Zero Third-Party Dependencies in `LocalSystem`:** `proxy_service.py` imports Python 3.11+ standard library modules only.
- **No Secret Leakage:** Verified `/_proxy/whoami` and logs never emit Entra ID JWTs or APIM API keys.

---

## Reproducing All Scans Locally

```powershell
$env:PYTHONPATH = ".\src"
python -m bandit -r .\src --severity-level all --confidence-level all
python -m ruff check .\src .\tests
$env:MYPYPATH = ".\src"; python -m mypy .\src\azure_ai_gatekeeper
python -m unittest discover -s .\tests -v
```
