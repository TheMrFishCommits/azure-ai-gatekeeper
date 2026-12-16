# Edge cases and how they are handled

This document lists the unusual, hostile or simply awkward situations that the software
has to cope with on a multi-user Windows host, and states for each one what happens and
where that behaviour lives in the code. The README's "Security model and known limits"
section gives the summary; this is the detail.

Conventions used in the tables:

- A row with test names is behaviour that an automated test asserts. Test names refer to
  `tests/`; "helper self-test" refers to `scripts/tests/Test-InstallHelpers.ps1`.
- **Limit** marks a situation that is known and is *not* fully handled; the row says what
  is left.
- "Parse-checked" means the script is checked for syntax in CI but that step has not been
  run for real.
- "Install job" refers to the `install-e2e` job in `.github/workflows/ci.yml`, which runs
  the installer, the service, agents under two standard user accounts (signed in to a
  stand-in sign-in service) and the uninstaller on a hosted runner. "Upgrade job" refers
  to the `upgrade-e2e` job, which installs 0.1.0 and runs the current installer over it.
  The logon job (`logon-e2e`) and the sessions job (`sessions-e2e`) log users on through
  Remote Desktop. What they do and do not exercise is listed at the end of this document.
- Everything is described at design level.

One service, running as LocalSystem, listens on loopback for every user of the host. For
each connection it works out which Windows user owns the calling process, asks that user's
agent (over a named pipe) for an Entra ID token, and forwards the request with that token.
The service never stores tokens; each agent keeps its own user's token cache.

Because the service is shared and privileged, the situations below fall into two groups:
one user trying to be taken for another, and one user trying to wear out or misdirect the
shared service.

## Who is calling

| Situation | What happens | Code | Test |
|---|---|---|---|
| The service must decide which user a connection belongs to | The owning process of the client end of the connection is looked up in the kernel TCP table and its user is read from the process token. | `win_security.resolve_socket_peer_identity` | `test_ipv4_loopback_socket_owner_resolution`, `test_ipv6_loopback_socket_owner_resolution`, `test_token_is_requested_only_for_the_connections_own_user` |
| The process that opened the connection has exited and its process ID now belongs to a different user's process | Refused. The connection's creation time is compared with the process's creation time; a process that is younger than its own connection cannot be the one that opened it. A missing timestamp on either side is also a refusal. | `win_security.verify_connection_owner` | `test_owner_younger_than_connection_is_refused`, `test_missing_process_creation_time_is_refused`, `test_missing_connection_creation_time_is_refused`, `test_pid_mismatch_is_refused` |
| The system clock is set back by more than the age of a calling process | That process is refused until the clock catches up or it restarts: both timestamps are wall-clock, and the check fails closed. | same | **Limit** |
| The caller cannot be identified at all | 403; unknown never means allowed. | `proxy_service._dispatch` | `test_unverified_caller_is_refused` |
| The caller is a service account (SYSTEM, LOCAL SERVICE, ...) | Refused: there is no user identity to act for. | `proxy_service._dispatch` | `test_service_account_caller_is_refused` |
| The connection does not come from loopback | Refused. `listen_host` must be `127.0.0.1` (or `localhost`) - other addresses in the loopback range are refused too, because the `Host` gate would not accept them. With `listen_ipv6` (on by default) the service also listens on `[::1]`, never on any other address. | `win_security`, `config.normalize_listen_host` | `test_non_loopback_rejected`, `test_listen_host_must_be_ipv4_loopback`, `test_other_loopback_addresses_are_refused` |
| A web page in a user's browser calls the port (the browser is that user) | 403. `http`, `https`, `file`, `null`, empty and browser-extension origins are refused; a browser request that carries no `Origin` but declares itself cross-site through fetch metadata is refused too. There is no allow list. | `proxy_service._browser_origin_problem` | `test_web_origins_are_refused`, `test_cors_preflight_from_a_web_origin_is_refused`, `test_browser_request_without_origin_is_refused_by_fetch_metadata` |
| A web page reaches the port under its own host name (DNS rebinding) | 403: `Host` must be `127.0.0.1`, `localhost` or `[::1]` with the listening port, and must appear exactly once. This applies to the local endpoints as well. | `proxy_service._host_allowed` | `test_unexpected_host_header_is_refused`, `test_missing_host_header_is_refused`, `test_host_gate_also_covers_local_endpoints` |
| A desktop application's embedded web view calls the port | Accepted (custom schemes are not web origins); it is still identified as its user. | `proxy_service.origin_allowed` | `test_desktop_webview_schemes_are_accepted`, `test_non_web_origin_is_accepted` |
| Another program running as the same user calls the port | Allowed and served with that user's identity. Programs of the same user are inside the trust boundary by design. | - | **Limit** (by design) |
| A socket is created by one process and handed to another | The TCP table names the creating process. The identity check is therefore as strong as the operating system's attribution of the socket, and there is no second factor such as a per-user secret. | - | **Limit** |

## The agent and the pipe

| Situation | What happens | Code | Test |
|---|---|---|---|
| A different user connects to a user's agent pipe | Refused by the pipe's access list (SYSTEM and that user only). | `pipe_ipc`, `win_security` SDDL builder | `test_sddl_builder` |
| The agent must decide whether its client is the service | Accepted only when every one of these holds: the pipe carries the built-in access list, opening the client process failed with exactly "access denied", and the client's session is session 0. The session is read from the pipe connection itself, because a standard user's agent has no access to the service's process and a lookup by process would always fail. Anything else is refused. | `pipe_ipc.UserNamedPipeServer._infer_system_client`, `pipe_ipc.get_pipe_client_session_id` | `TestAgentClientInference` (8 tests, one against a real pipe connection); `TestUninspectableClient` (2 tests: a full pipe exchange in which the lookup of the client process is refused) |
| Many requests reach one user's agent at the same moment | The agent creates its next listening pipe instance before it hands a connected one to a worker, serves at most one client fewer than the instance limit, and re-uses an instance whose client left before it was accepted, so the pipe never has zero instances: a caller waits for a free instance instead of being told the agent is not running, and the pipe name is never free for another process to take. | `pipe_ipc.UserNamedPipeServer._serve_loop` | `test_concurrent_calls`, `test_more_callers_than_instances_all_get_an_answer` |
| Accepting a connection on the agent's pipe fails | A client that connected and left before it was accepted is normal: the instance is reset and listens again. Any other failure, or 50 failures in a row, is logged as a warning; the agent then waits (longer each time, at most one second) and replaces the instance, creating the new one before it closes the old one, so the loop does not spin and the pipe name stays in existence. If no worker thread can be started for an accepted client, that is logged as an error and the client stays queued: the next free worker serves it, closes its instance and returns its slot, exactly once. | `pipe_ipc.UserNamedPipeServer._serve_loop` | `test_persistent_connect_error_warns_backs_off_and_recovers`, `test_client_left_fifty_times_in_a_row_warns_and_replaces_the_instance`, `test_other_error_after_a_client_left_is_reported_at_once`, `test_worker_start_failure_leaves_the_queued_client_to_its_worker` |
| The agent is stopped just as its accept loop is about to listen again | Stopping repeats its wake-up connection every 50 ms (for at most 3 s) until the accept loop has exited, because a single attempt can arrive while no instance is listening and be missed. This also holds when the loop runs in the caller's thread (`serve_forever`) and is stopped from another thread. | `pipe_ipc.UserNamedPipeServer.stop` | `test_stop_right_after_a_client_left_ends_the_accept_thread`, `test_stop_from_another_thread_ends_serve_forever` |
| A client of the agent's pipe connects and sends nothing, or gives up while waiting to be served | The agent's side of the pipe has no read deadline, and a request that was already sent is still handled after its caller has gone. Only the user's own processes and SYSTEM can connect, and the service bounds its own wait, so this affects only that user's agent. | - | **Limit** |
| That decision is an inference, not a proof | The agent cannot read the service's token over the current protocol. The conditions above are enforced by the kernel, but they do not name the service. The install job exercises the accepting case: the installed service, running as SYSTEM, is accepted by an agent running as a standard user, and that agent's log names its client as SYSTEM. The refusing cases are covered by the unit tests only. | - | **Limit**; install job (accepting case) |
| Another process creates a pipe with the agent's name first | The agent fails to start (it requires to be the first instance), so the situation is noticed. Requests for that user fail rather than being answered by the wrong party's token, since the service only accepts token-shaped replies and the token is useless for another identity. Service for that user is denied until the squatter is gone. | `pipe_ipc` | `test_duplicate_first_instance_blocked`; **Limit** (denial of service) |
| The agent is not running | 401 with a message that says so. | `proxy_service._fetch_user_jwt` | `test_agent_stopped_returns_clear_401`; install job (two accounts without an agent, while another user's agent runs) |
| The agent starts while the sign-in service cannot be reached, or `auth.tenant_id` names a tenant the sign-in service does not know | The agent starts and serves its pipe. MSAL is set up on first use, not at start; a failure is answered as `authority_unavailable` with the reason (bounded in length), shown by `status` and `whoami` as not signed in, remembered for 30 seconds so that a burst of requests does not repeat the failing call, and then tried again. The request gets 401 with that reason instead of "agent not running". | `msal_auth.MsalTokenProvider._ensure_app` | `tests/test_msal_auth.py`; install job (made-up tenant) |
| The agent does not answer (a sign-in window is open, or it hangs) | The service's pipe exchange has a deadline (`token_request_timeout_seconds`); on expiry the request gets 504 and nothing is forwarded. | `pipe_ipc._overlapped_transfer` | `test_slow_agent_times_out_and_fast_agent_still_answers`, `test_agent_timeout_becomes_a_504_and_nothing_is_forwarded` |
| A user's access token expires | The agent serves the token it holds while more than `auth.token_expiry_buffer_seconds` remain. After that it asks MSAL, which treats a cached token with less than five minutes left as expired and redeems the refresh token; the request carries the new token, and the user does nothing. | `msal_auth.MsalTokenProvider.get_token` | install job (160-second tokens through the installed service: reused while fresh, replaced after expiry by one refresh token grant) |
| The sign-in service refuses the refresh token (`invalid_grant`: revoked, expired, or a policy demands a new sign-in) | With the broker or browser flow and `auth.auto_interactive_login = true` (the installer's value) the agent opens a sign-in window for that request. If it is not completed before `proxy.token_request_timeout_seconds` (180 s), the request gets 504 `agent_timeout` and nothing is forwarded; other users are not affected; the agent keeps waiting for that window until it is completed or closed, and that user's further requests wait for it. With `auth_flow = "device_code"` (whatever `auto_interactive_login` says), or with `auto_interactive_login = false`, no sign-in is started: the request gets 401 `login_required` at once, with a message that says to run `azure-ai-gatekeeper login`, and nothing is forwarded. `login` signs the user in again without restarting the agent or the service. | `msal_auth.MsalTokenProvider.get_token`, `proxy_service._fetch_user_jwt` | `test_get_token_asks_for_login_without_starting_a_device_code`; install job (device code flow: 401 at once, no device code started by the agent, then `login`); the broker and browser flows and `auto_interactive_login = false` are not exercised; **Limit** (the wait for a window) |
| `auth_flow = "device_code"`: the user must see the code | Only the user starts a device code sign-in (a request never does, row above). `azure-ai-gatekeeper login` asks the agent to start one; the agent answers at once with the address, the code and its lifetime (never the device code itself), and the command prints them, then asks the agent for its status every 3 s until the sign-in has ended: exit 0 when signed in (the status is printed), 1 when it failed or the code expired (the reason is printed), 130 on Ctrl+C. The tray menu's sign-in shows the same text as a notification and changes its icon when the sign-in ends. The agent completes the sign-in in a background thread that does not hold the provider's lock while it waits, so token requests are served meanwhile. A second `login` while the code is valid gets the same code; signing out cancels a waiting sign-in, and a result that arrives after that is discarded. `status` reports `login_pending`, and `last_login_error` and `last_login_error_code` (bounded in length) after a failed sign-in. | `msal_auth.MsalTokenProvider.begin_device_code_login`, `agent.UserSessionAgent._handle_pipe_request`, `__main__._wait_for_device_code_login` | `tests/test_device_code_login.py` (12 tests); install job (each user's `login` prints the code, then the status; a code nobody enters ends with exit 1 and `expired_token`); the tray notification is not exercised |
| The agent answers with something that is not a token, or a broken frame | 502; the value is never placed in a header. | `proxy_service._fetch_user_jwt` | `test_token_that_is_not_token_shaped_is_never_forwarded`, `test_broken_agent_reply_becomes_a_502` |
| Health and identity endpoints are called | They never return tokens. The health endpoint is answered before the identity check (the installer and monitors rely on it) but behind the `Host` and `Origin` gates; it reports version and upstream address to any local caller. | `proxy_service` | `test_health_and_whoami_never_leak_tokens`; **Limit** (information only) |

## The listener

| Situation | What happens | Code | Test |
|---|---|---|---|
| Another process tries to bind the service's port while it runs | Impossible: the socket is bound with exclusive address use, and address reuse is off. On Windows the service refuses to start if it cannot set that option. | `proxy_service._ProxyHTTPServer.server_bind` | `test_port_cannot_be_bound_by_a_second_socket`, `test_listener_does_not_enable_address_reuse` |
| The IPv6 loopback address at the same port is already held by another process | The service refuses to start (clients resolving `localhost` to `::1` would otherwise reach that process). | `proxy_service.MultiUserProxyServer.start` | `test_start_is_refused_when_the_ipv6_loopback_port_is_taken` |
| The service is stopped or restarting and another user's process takes the port | Clients cannot tell: they do not authenticate the service. A harness would send its gateway API key to that process. No Entra ID token is exposed, because tokens are added by the service. | - | **Limit** |

## Shared-service resource limits

| Situation | What happens | Code | Test |
|---|---|---|---|
| A very large request body | 413 above `proxy.max_request_body_mb` (default 64). With a declared length the body is not read at all. | `proxy_service._read_request_body` | `test_declared_length_over_the_cap_is_refused_before_reading`, `test_chunked_body_over_the_cap_is_refused` |
| Negative, non-numeric or conflicting lengths; a length together with chunked encoding; bad chunk framing | 400. | `proxy_service._read_framed_body`, `_read_chunked_body` | `test_malformed_framing_is_refused` |
| A client connects and sends nothing, or sends headers a few bytes at a time | The connection is closed after `proxy.client_timeout_seconds`; the deadline covers the whole header phase, not each read. | `proxy_service._DeadlineSocketReader` | `test_silent_connection_is_closed`, `test_unfinished_request_head_is_dropped`, `test_head_deadline_covers_a_client_that_sends_a_little_at_a_time` |
| A client starts a body and never finishes it | 408 after `proxy.client_body_timeout_seconds`. | same | `test_incomplete_body_times_out_with_408` |
| One user opens many connections, silent or not | 429 above `proxy.max_connections_per_user`, sent as soon as the connection's owner is known, without waiting for a request, so excess connections do not each hold a thread until a timeout. The count covers the IPv4 and IPv6 listeners together; one user's connections do not count against another's; slots are returned on every exit path. | `proxy_service._Limits`, `_refuse_connection_over_user_limit` | `test_silent_connections_over_the_limit_are_refused_without_waiting`, `test_connections_over_the_limit_are_refused_and_slots_are_returned`, `test_one_users_connections_do_not_count_against_another`, `test_counters_return_to_zero_after_an_aborted_response`, `test_counters_return_to_zero_when_the_client_leaves_mid_body` |
| Connections arrive faster than their owners can be identified | Above `proxy.max_connections` (default 512) a connection is closed as it is accepted, with no response and no worker thread. | `proxy_service._ProxyHTTPServer.verify_request` | `test_connections_over_the_total_limit_are_closed_as_they_are_accepted`, `test_limit_is_shared_by_every_listener_of_the_service` |
| One user keeps many requests in flight (slow bodies, an open sign-in window) | 429 `too_many_requests` above `proxy.max_requests_per_user` (default 16), before a shared request slot is taken and before a token is requested. Other users are unaffected. | `proxy_service._dispatch` | `test_one_user_cannot_exceed_the_in_flight_limit` |
| A shared request slot is held while a body is read or a token is awaited | Still the case; the per-user in-flight cap bounds each user's share. | - | partly a **Limit** |
| A request with a body is sent to an endpoint that does not read bodies (health, identity, overload answer) | The connection is closed after the answer, so the unread body cannot be taken for a second request. | `proxy_service._answer_without_body` | `TestUnreadBodyClosesConnection` (4 tests) |

## Forwarding

| Situation | What happens | Code | Test |
|---|---|---|---|
| `.` or `..` path segments, including encoded (three layers), encoded separators, backslash and `;parameter` forms | 400 before a token is requested. | `proxy_service.has_dot_segment` | `test_dot_segments_are_detected_in_every_spelling`, `test_paths_with_dot_segments_are_refused` |
| An absolute-form request target (`GET http://host/...`) | 400. | `proxy_service._dispatch` | `test_non_origin_form_request_target_is_refused` |
| The harness's API key arrives as bearer token, `x-api-key`, `api-key` or query parameter | Moved to the gateway's key header; a key in the query is removed from the URL. | header mapping | `TestHeaders` (4 tests); install job, through the installed service, every style including `x-goog-api-key` |
| No API key although one is required | 401, no token requested. | same | `test_missing_api_key_returns_401` |
| The gateway answers 401 with a claims challenge | One forced refresh with those claims, one retry. The base64 challenge is decoded to the JSON object MSAL passes to the sign-in service; a challenge that is not base64 of a JSON object (or is over 8192 characters) is dropped and the refresh happens without claims. | `proxy_service._extract_claims_challenge` | `test_upstream_401_triggers_force_refresh_with_claims_and_retries`, `test_claims_challenge_is_decoded_or_dropped`; install job, with MSAL redeeming the refresh token |
| The upstream fails, or sends less than it announced, after the response has started | The client connection is reset; no second response is written into the stream, and a short body is not left looking complete. | `proxy_service._abort_connection` | `test_no_second_response_head_and_the_connection_is_dropped`, `test_http_client_sees_a_failed_response` |
| The gateway's response declares both `Transfer-Encoding: chunked` and `Content-Length` | Passed on as chunked: the body is read as chunked, so the declared length does not describe it and is dropped. The client gets a complete chunked response and the connection stays usable. | `proxy_service._forward_upstream_response` | `test_response_is_forwarded_as_chunked_without_the_stale_length` |
| A header value from the client is not valid for forwarding | Generic 400; the value (which may be a key) is not echoed into a log or traceback. | `proxy_service` | covered by `test_debug_logs_never_contain_keys_or_tokens` |
| The upstream URL is `http://`, or carries credentials, a query or a fragment | The service refuses to start. | `config.validate_upstream_url` | `test_plain_http_upstream_is_refused`, `test_malformed_upstream_urls_are_refused` |
| `verify_tls = false` in the config | The service refuses to start; the code path that skipped verification is removed. A private certificate authority is supported through the Windows trust store or `ca_bundle`. | `config.validate_service_config` | `test_disabling_tls_verification_is_refused`, `test_tls_context_always_verifies` |

## Configuration and logs

| Situation | What happens | Code | Test |
|---|---|---|---|
| The config file, its folder or the `ca_bundle` could be changed or replaced by a standard user | Service, agent and command line refuse to use it and say why. Owner and write access must be limited to SYSTEM, Administrators, TrustedInstaller or the account that is reading; links and hard-linked files are refused. | `win_acl.admin_control_problem`, `config.load_trusted_config` | `TestConfigTrust` (16 tests) |
| A `config.toml` lies in the working directory of a service account | Not searched. | `config.find_config_path` | `test_service_accounts_never_search_the_working_directory` |
| Limits or timeouts are zero, negative or not finite | Refused at start. | `config.validate_service_config` | `test_limits_must_be_positive_and_finite` |
| The config has a syntax error, or a value of the wrong type (a quoted number or boolean) | One-line refusal naming the setting, exit code 2; no traceback, and no silent conversion (a quoted `"false"` is not read as true). | `config.load_config`, `config.parse_config_dict` | `test_toml_syntax_error_is_a_one_line_refusal`, `test_wrong_typed_values_are_a_one_line_refusal_naming_the_setting` |
| A request line with a key in the query string is logged at debug level | The query is dropped from logged targets, and a filter on every handler masks key- and token-shaped values, including in exception text. | `logsafe` | `test_request_target_drops_query`, `test_redact_masks_keys_and_tokens`, `test_handler_filter_redacts_message_args_and_traceback`, `test_debug_logs_never_contain_keys_or_tokens` |

## Installation and removal

The installer, uninstaller and logon-task scripts need administrator rights. Their helper
functions are exercised by `scripts/tests/Test-InstallHelpers.ps1` against temporary
folders; the scripts as a whole are parse-checked, and run on one configuration by the
install, logon and upgrade jobs (see the end of this document).

| Situation | What happens | Code | Test |
|---|---|---|---|
| The config is written by Windows PowerShell 5.1, whose UTF-8 output starts with a byte-order mark the service cannot parse | The file is written without one, checked, and loaded once with the installed package before the service is started. A kept config that has one is repaired. | `Write-GkUtf8NoBom`, `Remove-GkUtf8Bom` | helper self-test; upgrade job (0.1.0 wrote its config with the mark; the upgrade removes it) |
| The data folder already exists with entries that let users write | Owner is set to Administrators and the access list is replaced (not merged) with a protected one; the result is read back and any difference aborts the install. Users can traverse the folder and read `config.toml`, nothing else. | `Set-GkProtectedAcl`, `Protect-GkDataDirectory` | helper self-test |
| The data folder, or something in it, is a link | The install aborts. | same | helper self-test |
| The data folder was created beforehand by a standard user | Not adopted: a folder whose owner is not SYSTEM, Administrators or TrustedInstaller is moved aside under a timestamped name and a fresh one is created. | `Move-GkDirectoryAside`, `Test-GkOwnerTrusted` | helper self-test; call site parse-checked |
| `-ProgramDataDir` is mistyped and names a system folder, a drive root or someone's data | Refused by install and by purge. The folder must be new, empty, or carry the marker file an earlier install wrote; system locations, their parents, drive roots and top-level folders are never accepted. (The default location without a marker is accepted for install, so that upgrades work, but never for purge.) | `Get-GkDataDirectoryState`, `Get-GkDataLocationProblems` | helper self-test |
| `-ProgramDataDir` contains `%` (an environment variable reference such as `%ProgramData%`) | Refused by install and by purge. Paths are taken literally and never expanded, so the folder that is checked is the folder that is used; the uninstaller lists and deletes only the path the check returned. | `Get-GkDataLocationProblems`, `ConvertTo-GkComparablePath`, `scripts/uninstall.ps1` | helper self-test |
| A folder above the data folder is a junction or link | Refused by install and by purge, whether or not the data folder itself exists yet: every existing folder above it, up to but not including the drive root, must be an ordinary folder. | `Get-GkDataDirectoryState` | helper self-test |
| An upgrade keeps a config the new version would refuse | The install stops before the existing service or program folder is touched, and says what to edit. New and kept configs are checked with the packaged validator first. | `Test-GkConfigWithPackage` | helper self-test; upgrade job (`http://` gateway, then `verify_tls = false`, kept from 0.1.0) |
| The config that will be in use (new or kept) sets `listen_port = 0` | The install stops before the existing service or program folder is touched: Windows would pick a different port at every start, so the installed service would have no known address. The service's own validator still accepts 0. | `Test-GkConfigWithPackage` | helper self-test (needs a wheel); installer flow parse-checked |
| The kept config uses a non-default port | The health check after install uses the port from the config in use. | installer | parse-checked |
| The data folder is not in the default location and a user runs the self-check script | The installer records the config path in the program folder and the script passes it on every command. | `Write-GkConfigPointer`, `Check-MyProxy.cmd` | helper self-test |
| `python` or `nssm` on `PATH` is in a location a standard user can write | Not used and not executed; the reasons are printed. A candidate must be on a local fixed drive, not reached through a link, owned by SYSTEM, Administrators or TrustedInstaller, and not writable by others, and the same holds for every parent folder. | `Get-GkPathTrustProblems` | helper self-test |
| Packages for the service come from a mutable package index | The service environment contains the project wheel and no third-party package. The agent environment installs from a lock file with hashes. Both live in the protected program folder and run with Python's isolated mode. | installer, `requirements/agent.txt` | CI lock and wheel steps |
| The NSSM binary is replaced | Its SHA-256 is printed, can be pinned with `-NssmSha256`, and the copy placed in the program folder is checked again. | installer | install job (matching hash only; the refusal of a mismatch is in the helper self-test) |
| The service does not come up after install | The install fails instead of reporting success. | installer | parse-checked (the install job only sees the service come up) |
| Uninstall | Removes the logon task, running agents, the service and the program folder; keeps config, logs and token caches unless `-Purge` is given, and prints what was removed and kept. `-Purge` deletes a data folder only if it carries the marker file and has a trusted owner. A cache folder that is a link is skipped, never followed. | `scripts/uninstall.ps1`, `Remove-GkUserCache` | helper self-test; install job (default, then `-Purge`, then again with nothing installed) |
| Uninstall cannot reach everything | Not removed: caches of profiles not on the machine or in a custom cache folder, Windows sign-in broker state, packages an earlier release installed into a machine-wide Python. | - | **Limit** |
| The executables and scripts are downloaded and run | They are not code-signed. | - | **Limit** |

## What has been run for real, and what has not

### The install job

The `install-e2e` job in `.github/workflows/ci.yml` runs on a hosted Windows runner (an
elevated, disposable machine) for every pull request and every push to `main`. It uses
made-up tenant, client and scope identifiers and a made-up API key, a stand-in HTTPS
gateway on loopback (`tests/e2e/standin_gateway.py`) with a certificate authority created
in the job, and, for the sign-in steps, a stand-in sign-in service. It does the following and fails if any check does not hold.

1. **Inputs.** Builds the wheel. Copies the runner's Python to a folder under
   `C:\Program Files` (the runner's own Python is in a folder standard users can write
   to, which the installer refuses). Takes `nssm.exe` from a version-pinned package whose
   embedded archive is compared with a pinned SHA-256 before anything is extracted, and
   passes the SHA-256 of `nssm.exe` to the installer as `-NssmSha256`. Puts the release
   (scripts, wheel, lock file, `tools\nssm.exe`) under `C:\Program Files`.
2. **Install.** Runs `scripts\Install-AzureAIGatekeeper.ps1` under Windows PowerShell 5.1
   with the parameters shown in the README, plus `-PythonExe`. Then reads back: the
   service exists, starts automatically, runs as LocalSystem through the private NSSM copy
   with the documented command line, its process runs as SYSTEM in session 0, the port is
   listened on at `127.0.0.1` and `::1` only, the health endpoint answers with the wheel's
   version and the configured gateway, the program folder has the documented layout (the
   service environment holds this package and nothing else), owner and access entries of
   the program folder, the data folder, `config.toml`, `logs\` and the marker file are
   exactly as documented, the configuration has no byte-order mark, and the logon task has
   the documented group, run level, trigger, instance policy and command line.
3. **Configuration edit and reinstall.** An administrator edit adds `proxy.ca_bundle`; the
   service restarts with it, and the TLS context the installed service builds accepts the
   stand-in's certificate with the bundle and refuses it without. The installer is then
   run again without settings: the previous service is removed, the existing
   configuration is kept byte for byte, and every check of step 2 holds again.
4. **Callers.** Creates two local accounts that are members of Users only (random
   passwords that are never printed) and runs a probe (`tests/e2e/probe_client.py`) as
   each of them and as the runner's administrator. Without any agent: the service
   identifies each caller by its own SID, over IPv4 and IPv6, and answers
   `agent_not_running`. As a standard user: `config.toml` can be read; the data folder
   cannot be listed or written, logs and marker cannot be read, and nothing in the program
   folder can be changed.
5. **Service and agent under different accounts.** Starts the agent as the first standard
   user with the program and arguments of the logon task. The service (SYSTEM) then
   reaches that user's agent over the user's pipe, the agent accepts it, and the agent's
   own answer comes back: `whoami` reports the agent as connected and not signed in, and a
   request with an API key gets 401 `authority_unavailable` (the made-up tenant is not
   known to the sign-in service) instead of `agent_not_running`. The agent's debug log
   names its client as `NT AUTHORITY\SYSTEM` for the service's requests and as the user
   for the user's own `status` command. `Check-MyProxy.cmd` run as that user shows the
   same. Meanwhile the second standard user and the administrator still get
   `agent_not_running`, and the second user is denied when opening the first user's pipe.
   For every account: a foreign `Host` header, a web-page `Origin`, a cross-site request
   and a `..` path segment are refused with their documented codes, and a request without
   an API key is refused before the agent is asked.
6. **Logs and gateway.** The service log shows the refused requests, no traceback and no
   pipe security alert; neither it nor the agent log contains the API key the probes
   sent. Up to this point the stand-in gateway has received no forwarded request.
7. **Sign-in, token injection and streaming.** First, the installed agent code is given an
   authority on `127.0.0.1` as `auth.tenant_id`: it reports `authority_unavailable`
   because MSAL asks Microsoft's instance discovery about the host and is told it is not
   an authority (`invalid_instance`), so a stand-in cannot simply be put on loopback under
   its own name. The job therefore uses the national-cloud authority form that
   `auth.tenant_id` accepts, `https://login.microsoftonline.us/<tenant>` (a host MSAL
   knows, so it skips instance discovery), adds hosts-file entries that point that name
   at `127.0.0.1` and `::1`, and runs a stand-in sign-in service there
   (`tests/e2e/standin_idp.py`) with a certificate from the job's certificate authority.
   The default trust store refuses that certificate; only the agents trust it, through
   `REQUESTS_CA_BUNDLE` set in the command file their task runs. Nothing turns
   certificate verification off, and the product code is the code that ships.
   An administrator edit sets that authority and `auth_flow = "device_code"`; the service
   restarts. Each of the two standard users gets an agent (the logon task's program and
   arguments, console interpreter, debug logging) and runs `azure-ai-gatekeeper login`:
   the agent fetches the OpenID configuration, starts a device code flow and answers at
   once with the instructions, which the command prints (the stand-in's code is the one
   shown); the agent polls until the stand-in approves (one `authorization_pending`, then
   tokens) and writes its DPAPI-encrypted cache, and the command, asking for the agent's
   status meanwhile, prints the signed-in account and exits with 0. The two users get
   different identities. Then, from each user's own process (`tests/e2e/signed_client.py`):
   - every API key style of the README table (`Authorization: Bearer`, `x-api-key`,
     `api-key`, `Ocp-Apim-Subscription-Key`, `x-goog-api-key`, `?key=`) is forwarded once
     with `Authorization: Bearer <a token the stand-in issued to that user>` and the API key
     in `Ocp-Apim-Subscription-Key` and `api-key`; `x-api-key` and `x-goog-api-key` are not
     passed on, and `?key=` is taken out of the query while other parameters stay. The
     gateway records SHA-256 fingerprints and the token's identity claims, not values;
   - both users send requests at the same time: every request of each user carried a
     token issued to that user and never one issued to the other;
   - a server-sent event stream (six events, one second apart) reaches the client event
     by event: each one arrives before the gateway sends the next;
   - a 401 with a claims challenge from the gateway makes the agent redeem its refresh
     token with that challenge as a JSON `claims` parameter (the stand-in refuses anything
     else, as the OpenID Connect specification requires), and the request is sent again
     with the new token and answered 200; a gateway that answers 401 every time gets
     exactly two attempts and the client gets the gateway's 401;
   - a restarted agent reports the user as signed in and serves a request from its
     encrypted cache, with no device code or token request to the sign-in service;
   - **token expiry**: the stand-in is switched (through a control file only
     administrators can write) to 160-second tokens. The next token the agent gets is
     reused for a request right after, without a request to the sign-in service; once it
     has expired, the next request is forwarded once, with a new token for the same
     account that came from one refresh token grant without claims (no 401, no device
     code). The gateway received it after the old token's `exp` and before the new one's.
     Agent and service processes are the same as before;
   - **a refused refresh token**: the stand-in refuses every refresh token issued so far
     (`invalid_grant`). With the installer's configuration (`auto_interactive_login =
     true`), the next request makes the agent redeem its refresh token (refused) and the
     client gets 401 `login_required` at once, with a message that names
     `azure-ai-gatekeeper login`; nothing is forwarded, the agent starts no device code
     sign-in, and the service did not wait for it. The second user's request is answered
     200 with that user's own token. The user then runs `login` while the stand-in leaves
     device codes uncompleted and gives them a 12-second lifetime: the command prints the
     code and exits with 1 and `expired_token` once it has expired. A second `login`, with
     the stand-in approving again, signs the same account in; the command printed that
     sign-in's code, the next request carries its token, and agent and service processes
     are still the same.
   Finally every service log, agent debug log, client output, both stand-ins' records,
   `config.toml` and both encrypted caches are searched for every access, ID and refresh
   token and device code the stand-in issued (also for JWT signatures alone, in UTF-8 and
   UTF-16): none is found. The API key is in no service or agent log.
8. **Uninstall.** Runs the copy of `uninstall.ps1` in the program folder while both
   signed-in agents are running: service, logon task, agent processes, pipe and program
   folder are gone; `config.toml` (unchanged), the logs, the marker and both users' token
   caches are kept. Then runs `uninstall.ps1 -Purge` from the release folder: the data
   folder and both cache folders are gone ("Token caches in 2 of N local user profiles"),
   and ProgramData, the rest of the profiles, the release folder and Python are untouched.
   A third run, with nothing installed, exits with 0.

### Where the install job differs from a real deployment

- **The agent is not started by the logon task.** In this job the task is registered and
  its definition is checked, but its "at logon" trigger does not fire. A separate task
  starts the same program with the same arguments as the standard user, who is not logged
  on, so the agent runs in session 0 without a desktop instead of in a user's desktop
  session. The logon job (below) fires the trigger with a real Remote Desktop logon, but
  signs nobody in; the sessions job does both, for two users at once.
- **The sign-in service and the gateway are stand-ins.** The sign-in service answers
  under `login.microsoftonline.us` because the runner's hosts file says so, approves
  device codes without anyone signing in (except those the job tells it to leave
  uncompleted), refuses refresh tokens only when the job tells it to, issues tokens with
  the lifetime the job sets, and signs them with a key that exists
  only in that process; the stand-in gateway does not validate them. Nothing is
  exchanged with Microsoft Entra ID except the anonymous instance-discovery and metadata
  requests MSAL makes for the made-up tenant and for the loopback authority.
- **The agents trust the stand-in through `REQUESTS_CA_BUNDLE`**, set in the command file
  their task runs. A deployment trusts Microsoft's public certificates and does not set it.
  The variable replaces, for the HTTPS requests of the agent process (MSAL's), the
  certificate list `requests` otherwise uses.
- **The signed-in agents run with the console interpreter and debug logging**, started by
  their own tasks through that command file, instead of the logon task's windowless
  interpreter. Program and arguments are otherwise the logon task's. The device code flow
  is used because it needs no browser; the broker (WAM) and browser flows are not run.
- **Python is a copy** of the runner's installation, not a machine-wide installation made
  by the Python installer, and it is passed with `-PythonExe`.
- **The `.cmd` wrappers for installing and uninstalling are not run** (they ask for
  elevation and keep a window open); the scripts they start are run directly.
- **One runner image.** Windows Server as provided by the hosted runner, Windows
  PowerShell 5.1 for the scripts, one Python version, default folders and default port.

### The logon job

The `logon-e2e` job fires the logon task with a real desktop logon. It installs the
product as the install job does (made-up identifiers, no stand-ins), then:

1. **A Remote Desktop logon.** Creates a local account that is a member of Users and
   Remote Desktop Users only (random password, never printed; no "log on as a batch job"
   right), switches Remote Desktop on, stores the account's credential for
   `TERMSRV/127.0.0.2` in the runner account's credential store (through `CredWrite`, so
   the password is on no command line), lets the client use a saved credential with NTLM
   (a workgroup machine has no Kerberos) and accept the server's self-signed certificate,
   and runs `mstsc.exe /v:127.0.0.2` from the runner's own desktop session. Windows performs
   the whole interactive logon: a session on an `RDP-Tcp` window station is active for the
   account, Explorer runs as the account in that session, and the Security log records a
   RemoteInteractive (type 10) logon. Network Level Authentication stays on.
2. **The logon task started the agent.** Checked from the administrator side: the agent's
   pipe exists; the agent processes (the virtual environment's `pythonw.exe` launcher and
   the interpreter it starts) run as the account, in that session, and were created after
   the logon began; the task's last run is after the logon began; Task Scheduler's
   operational log (switched on by the job, as it is off by default) shows the task
   launched "due to user ... logon" (event 119), no start by hand (event 110), and the
   launcher's process ID as the process it created for the task (event 129). The job
   never starts the agent.
3. **From inside the session.** A "run only when the user is logged on" task runs commands
   as the account in its desktop session. The probe of the install job runs there: the
   service identifies the caller by its SID and in that session, reaches the agent and
   passes on its own answer (not signed in; 401 `authority_unavailable` for the made-up
   tenant instead of `agent_not_running`), and every gate and file permission check of the
   install job holds. The user's own `status` reaches the agent, which reports the
   account, the session and the reason it has no token. A check in the session finds a
   taskbar, the tray icon's windows of the agent process, and an icon of that window in
   the notification area (`Shell_NotifyIconGetRect` succeeds; screenshots are kept only
   when the job fails).
4. **Logoff.** The session is logged off; the session, the agent processes and the pipe
   are gone.

Where it differs from a deployment: Remote Desktop to the machine itself from the runner's
console session, one user, nobody signs in (the tray menu and its sign-in are not used),
and Remote Desktop, Task Scheduler's operational log and the saved-credential policy are
switched on by the job.

### The sessions job

The `sessions-e2e` job logs two users on at the same time and disconnects and reconnects
one of them. It installs the product as the logon job does, starts the stand-in gateway
and sign-in service of the install job, and makes the administrator's edits of
`config.toml` (`ca_bundle`, the stand-in authority, the device code flow) before anybody
logs on, so the agents the logon task starts use them. Then:

1. **Two Remote Desktop sessions at once.** Two local accounts, members of Users and
   Remote Desktop Users only, each with a saved credential for its own loopback address
   (`TERMSRV/127.0.0.2`, `TERMSRV/127.0.0.3`), and one `mstsc.exe` per account. Both
   sessions are active at the same time on `RDP-Tcp` window stations, with Explorer
   running as each account and a RemoteInteractive (type 10) logon of each in the Security
   log. Windows Server without Remote Desktop Services allows two connected sessions and
   counts the runner's own console session as one: with it and the first user's session
   connected, the second user got "There are too many users signed in" and a list of
   sessions to disconnect, and the session ended about 30 seconds later. Disconnected
   sessions do not count. Disconnecting the runner's session alone did not help: the
   image logs the runner account on automatically, which put that session straight back
   on the console. So the job switches automatic logon off, disconnects the runner's
   session (its processes, the job's step and the first client included, keep running;
   the console gets a new session without a user), checks that the first user's session is still
   active, and then logs the second user on.
2. **One agent per session.** For each user: the agent's pipe exists and the two names
   differ; the agent processes run as that user, in that user's session, were started
   after the logons began, and form one tree (launcher and interpreter) whose launcher is
   the process Task Scheduler created for the logon task (event 129); the task was
   launched once per user because that user logged on (event 119), never by hand. No
   other agent runs.
3. **Before anyone signs in**, a process in each session (a "run only when the user is
   logged on" task) runs the probe: the service identifies the caller by that user's SID,
   in that session, and reaches an agent that answers with the device code flow and is not
   signed in; requests get 401 `login_required` (the agent's own answer, not
   `agent_not_running`). Opening the other user's agent pipe directly is refused (access
   denied), in both directions. Each user's own `status` names that user and session.
4. **Each user signs in from inside their own session** with `azure-ai-gatekeeper login`:
   each command shows its own code, ends signed in, and the two users get two different
   identities and an encrypted token cache in their own profiles. The agents are still
   the ones the logon task started.
5. **Requests from both sessions at once.** A client in each session sends 25 requests;
   the two bursts overlap in time. For each: the service identified the caller as that
   user in that session and reached the agent signed in as that user's identity; every
   request was answered 200; every request the gateway received from that session carried
   exactly one bearer token, one the stand-in issued to that user's identity and never the
   other's; every forwarded request came from one of the two sessions; the service logged
   the requests under each user's SID and raised no pipe security alert.
6. **Disconnect.** A client started in the first user's session before the disconnection
   asks the service who it is and sends a request every two seconds. The session is
   disconnected (`WTSDisconnectSession`, what `tsdiscon` does) and its client closed: the
   session stays logged on as Disconnected, the other session stays active, the agent
   processes (the same IDs) and the pipe remain, and the client keeps running. Five or more
   rounds sent while the session was disconnected were each identified as that user in
   that session, reached the agent signed in as that user's identity, and reached the
   gateway with that user's token (200). The other user is served meanwhile.
7. **Reconnect.** `mstsc.exe` with the same saved credential: the same session ID comes
   back active (the Local Session Manager logs a reconnection, event 25) and the user has
   one session. Twenty seconds later the agent processes are the same IDs, still one agent,
   still in that session, and Task Scheduler has logged nothing for the logon task since
   the reconnection began (its at-logon trigger fired once for this user in all). The
   client started before the disconnection still sends requests; a new process in the
   reconnected session is identified as the user and served with that user's token. Every
   round of that client (connected, disconnected, reconnected; about 20) was served for
   that user's identity, and no request from that user ever reached the gateway with
   another identity's token.
8. **Logoff.** Both sessions are logged off: the sessions, both users' agents and both
   pipes are gone.
9. No token, refresh token or device code the stand-in issued appears in the service logs,
   the configuration, the clients' output, the stand-ins' records or (in plain text) the
   two encrypted token caches.

Where it differs from a deployment: as in the logon job (Remote Desktop to the machine
itself, settings switched on by the job), plus the install job's stand-ins. The agents the
logon task starts trust the stand-in through `REQUESTS_CA_BUNDLE`, which the job sets for
the machine before anyone logs on (the install job sets it in its agent tasks' command
file instead) and removes at the end. The runner's own session is disconnected and
automatic logon switched off, which a deployment would not do; there, a console user would
take one of the two connections Windows Server allows without Remote Desktop Services. The
disconnection is made by an administrator (`WTSDisconnectSession`) and the client is then
closed, not by a network failure or an idle time limit.

### The upgrade job

The `upgrade-e2e` job installs 0.1.0 (commit `3c2ab8c`) on a hosted runner as its README
says, then runs the current installer over it. 0.1.0 is put together as a release folder
in `C:\Tools\azure-ai-gatekeeper` (the README's example): the tagged sources, the wheel
built from them in `dist\` (the 0.1.0 installer installs that before it falls back to the
sources) and the pinned `nssm.exe` in `tools\`. The machine-wide Python is first on
`PATH`, where the 0.1.0 installer looks for it. That installer also prefers an
`nssm.exe` on `PATH` to its `tools\` copy, and the runner image has one (installed by
Chocolatey), so the 0.1.0 service runs under that NSSM, not the pinned one.

1. **0.1.0 as its README says does not finish.** Its installer (unattended command line,
   Windows PowerShell 5.1) installs the package and the agent's dependencies into the
   machine-wide Python, writes `config.toml`, registers the NSSM service, and then fails
   at `Start-Service`: the file starts with a UTF-8 byte-order mark (Windows PowerShell
   5.1's `Set-Content -Encoding UTF8`), which the 0.1.0 service cannot parse
   (`tomllib.TOMLDecodeError` in its log). The logon task is never registered and nothing
   answers on the port. This is the defect 0.2.0 fixed (CHANGELOG, "Installation").
2. **Upgrade from that state.** The current installer takes over the unmarked default data
   folder (`legacy-default`), keeps `config.toml` byte for byte except for the mark, which
   it removes with a warning, removes the 0.1.0 service before anything else, and leaves
   everything the install job checks after an install (service, folders, access lists,
   logon task, health with the new version; the 0.1.0 tracebacks already in the service
   log are not counted). The data folder now carries the marker, the content of every
   0.1.0 log file is still in the log folder (NSSM, configured by both releases to rotate
   its files, renames them with a time stamp when the service starts), and the 0.1.0
   package stays in the machine-wide Python, unused.
   `uninstall.ps1 -Purge` then removes the service, logon task, program folder and data
   folder, lists the machine-wide package as kept, and leaves it and the 0.1.0 release
   folder in place.
3. **0.1.0 repaired by an administrator.** 0.1.0 is installed again on the clean runner
   (it fails the same way), the mark is removed by hand and the 0.1.0 installer run again
   without settings: it keeps the file, its service runs and answers as 0.1.0, and its
   logon task starts the machine-wide `pythonw.exe`.
4. **Refused configurations.** With `upstream_base_url` set to an `http://` URL, and then
   with `verify_tls = false`, the current installer stops with "would be refused by the
   version being installed. Nothing has been changed; the installed version keeps
   running." and the validator's reason, before its step 2. Service, NSSM parameters,
   logon task, `config.toml`, the data folder's access list and marker, the absence of a
   program folder and the machine-wide package are unchanged, and the 0.1.0 service still
   answers.
5. **Upgrade from the running 0.1.0**, with the original file restored: the same checks as
   in step 2, without a mark to remove; the service and logon task of 0.1.0 are replaced.
   Then `-Purge` as in step 2.

### Not exercised anywhere

- A real Entra ID tenant, a real sign-in (broker, browser, or device code with a person
  approving it), a token a real gateway validates, Continuous Access Evaluation with real
  claims, and a real Azure AI Gateway.
- A refused refresh token with `auto_interactive_login = false` (401 `login_required`),
  or with the broker or browser flow, where the sign-in the agent starts is a window the
  user can complete; a device code left for its full Entra ID lifetime of 15 minutes.
- More than two users logged on interactively at the same time (that needs Remote Desktop
  Services), a console logon, one user with two sessions at once (Windows restricts each
  user to one session by default; the agent's pipe name is per user, and a second agent
  of the same user fails to create it, by design of `FILE_FLAG_FIRST_PIPE_INSTANCE`), a session disconnected by a network failure or an
  idle time limit, a reconnection from another client machine, a token that expires while
  its user's session is disconnected, and signing in or out from the tray menu (and its
  sign-in notification).
- An agent the service must refuse because it runs under the wrong account (a squatted
  pipe name) on a real installation; the unit tests cover that with one account.
- Custom `-InstallDir`, `-ProgramDataDir`, `-ListenPort`, `-WheelhouseDir`, the
  interactive prompts of the installer, and upgrades from releases other than 0.1.0 or
  with a 0.1.0 that used the native Windows-service wrapper instead of NSSM.
- Installer failure paths on a real machine (untrusted inputs, a data folder that must be
  moved aside, a service that does not come up); their helpers are covered by the helper
  self-test.
- The native Windows-service wrapper (the alternative to NSSM), which has no automated
  test.
