# Changelog

## Unreleased

### Fixes

- **Claims challenges from the gateway.** After a 401 with
  `WWW-Authenticate: Bearer ... claims="<base64>"` the service passed the base64 text to
  the agent as the claims challenge, and MSAL sent it to the sign-in service as the
  `claims` parameter, which must be JSON; the refresh that should satisfy the challenge
  would have been refused. The service now decodes the challenge (standard or URL-safe
  base64, with or without padding) and passes on the JSON object; a value that is not
  base64 of a JSON object, or is longer than 8192 characters, is dropped and the token is
  refreshed without claims, as before for a 401 without a challenge.
- **`auth.enable_tray = false` had no effect.** The `agent` command passed "show the tray
  icon" to the agent whenever `--no-tray` was not given, so the setting was never read.
  The setting now decides; `--no-tray` still turns the icon off.
- **The device code flow showed its code to nobody.** With `auth.auth_flow = "device_code"`
  the code to enter was written only to the agent's log, and the agent the logon task
  starts has no window and no log: `azure-ai-gatekeeper login` and the tray menu's sign-in
  printed or showed nothing until the sign-in had ended, which it could not. A request
  that found no usable token (for example after the sign-in service refused the refresh
  token) started a device code sign-in nobody could see and kept the agent busy until the
  code expired (15 minutes with Entra ID), so that user's requests got 504
  `agent_timeout`. Now `login` prints the address and code at once and waits until the
  sign-in has ended (exit 0 when signed in, 1 when it failed or the code expired, 130 on
  Ctrl+C); the tray menu shows them as a notification and updates its icon when the
  sign-in ends; and a request never starts a device code sign-in: it gets 401
  `login_required` at once, telling the user to run `login`. Token requests are served
  while a sign-in waits for its code, and signing out cancels a waiting sign-in. The
  `status` answer has `login_pending`, and `last_login_error` after a failed sign-in.

### Tests and CI

- **Sign-in and forwarded requests on an installed system.** The install job now signs two
  standard users' agents in with the device code flow to a stand-in sign-in service
  (reached under the national-cloud authority name through the runner's hosts file and
  trusted by the agents only, through `REQUESTS_CA_BUNDLE`) and sends requests from each
  user's own process through the installed service to a stand-in gateway. It checks each
  user's token in each request, every API key style, streaming, the refresh after a 401,
  a restarted agent using its cache, and that no issued token appears in any log. An
  authority on a loopback address is shown to be refused by MSAL.
- **Token lifetime.** The install job also lets a short-lived token expire (the next
  request carries a new token from a silent refresh token grant) and has the sign-in
  service refuse the refresh token: the client gets 401 `login_required` at once with
  nothing forwarded and no device code started by the agent, other users are served, a
  `login` whose code nobody enters exits with 1 when the code expires, and
  `azure-ai-gatekeeper login` restores service without restarting the agent or the service.
- **Logon task.** A new job logs a standard user on through Remote Desktop from the runner
  to itself and checks that the logon task, not the job, started the agent in that
  session, that a process in the session reaches it through the service, that its tray
  icon is in the notification area, and that it ends at logoff. The test user's
  password is stored for the Remote Desktop client without appearing on a command line.
- **Two users at once; disconnect and reconnect.** A new job keeps two standard users'
  Remote Desktop sessions active at the same time. It checks that the logon task starts
  one agent per session, as that user, with its own pipe, and that each user signs in
  from inside their own session. Requests from both sessions, also at the same time,
  reach the gateway with that user's token only, and neither session can open the
  other user's pipe. A session disconnected while a process in it keeps sending requests
  stays logged on and is still served; reconnected, it is the same session with the same
  agent, and the logon task does not run again. Windows Server without Remote Desktop
  Services allows two connected sessions and counts the runner's console as one, so the
  job disconnects the runner's own session first. See
  [docs/EDGE_CASES.md](docs/EDGE_CASES.md#the-sessions-job).
- **Upgrade from 0.1.0.** A new job installs 0.1.0 as its README says, which stops when
  its service cannot read its own configuration, and runs the current installer over
  that and over a working 0.1.0. A kept configuration with an `http://` gateway or
  `verify_tls = false` stops the installer before it changes anything. See
  [docs/EDGE_CASES.md](docs/EDGE_CASES.md#the-upgrade-job).

## 0.2.0

### Security

- **Caller identity.** The process that owns a connection must be no younger than the
  connection's client socket; a process ID that was reused after the original caller
  exited is refused, as is any caller whose creation time cannot be read.
- **Browser-borne requests.** `Host` must name the loopback listener; web, `null` and
  browser-extension origins are refused, as are browser requests that declare themselves
  cross-site. These checks run before any endpoint is answered.
- **Listener.** Exclusive bind on the IPv4 loopback address `127.0.0.1` and, when
  `listen_ipv6` is enabled, on the IPv6 loopback address `[::1]`; no other address is
  accepted for `listen_host`. The service refuses to start if the IPv6 loopback address
  at the same port is held by another process.
- **Resource limits.** Request body cap, request-framing validation, client header and
  body deadlines, and an enforced deadline on the token request to the user's agent.
  Connections are limited before anything is read from them: beyond the total limit a
  new connection is closed as it is accepted, and beyond a user's own limit it is
  answered with 429 and closed at once. Requests in progress are limited per user as
  well as in total, so one user cannot occupy most of the shared request slots. All
  limits are shared by the IPv4 and the IPv6 listener.
- **Response integrity.** A request that is answered without reading its declared body
  (health, whoami, overload) closes the connection, so the body is never parsed as a
  further request. If the gateway's response fails or ends short after its headers were
  passed on, the client connection is dropped; no second response is written into the
  stream. A gateway response that declares both chunked encoding and a length is passed
  on as chunked, without the length.
- **Upstream.** `https://` only; TLS certificate verification can no longer be disabled.
  Paths with `.` or `..` segments (in any encoding) and absolute-form request targets are
  refused.
- **Configuration trust.** Service, agent and command line refuse a config file, config
  folder or CA bundle that a standard user could change or replace.
- **Agent.** A standard-user agent cannot inspect the service's process, so it accepts
  the service as its client only when all of these hold: the pipe carries the built-in
  access list (SYSTEM and the user), opening the client process was refused with
  access-denied, and Windows reports session 0 for the client of that pipe connection
  (`GetNamedPipeClientSessionId`, which needs no access to the client process). Anything
  else is refused. The service validates what the agent returns before using it.
  The agent keeps a listening pipe instance at all times (the next one is created before
  a connected one is handed to a worker), so concurrent requests wait instead of failing
  and the pipe name is never momentarily free.
  A failing accept is logged and retried after a pause on a replacement instance instead of
  in a tight loop, and stopping the agent waits for its accept loop to end.
- **Logging.** Keys and tokens are masked on every log handler; request targets are logged
  without their query string.

### Fixes

- **The agent starts without the sign-in service.** MSAL was set up when the agent
  started, which contacts the sign-in service; if that failed (no network yet, or an
  `auth.tenant_id` the sign-in service does not know) the agent exited, and callers were
  told that no agent was running. MSAL is now set up on first use. A failure is answered
  as `authority_unavailable` with the reason, `status` and `whoami` show the agent as
  running and not signed in, and the next request after 30 seconds tries again.

### Installation

- The installer writes the configuration without a byte-order mark, so a fresh install
  starts under Windows PowerShell 5.1.
- The data folder is owned by Administrators with a protected access list that is read
  back and verified; users can read `config.toml` and nothing else.
- Python and NSSM are resolved to absolute paths in locations standard users cannot write.
  The service and the agent run from dedicated virtual environments in the program folder;
  third-party packages are installed from a lock file with hashes
  (`requirements/agent.txt`), and the service environment contains none.
- Every input is checked before the previous installation is touched, including the
  configuration that will be in use: a new one, or an existing one that is kept, is
  checked with the validator inside the package wheel. A configuration the service
  would refuse stops the installation with a message that says what to edit, and so does
  `listen_port = 0` (a port chosen by Windows at every start).
- The data folder must be new, empty, or carry the marker file
  (`.azure-ai-gatekeeper-data`) that the installer writes; drive roots, top-level folders,
  Windows, Program Files, ProgramData itself, the profiles folder and user profile folders
  are refused, as are a path that contains `%` (environment variable references are not
  expanded) and a folder that lies below a junction or link. The unmarked default folder
  of an earlier release is accepted;
  `-AdoptExistingDataDir` accepts another unmarked folder on request. An existing data
  folder that is not owned by SYSTEM, Administrators or TrustedInstaller is renamed to
  `<name>.untrusted-<timestamp>` and a new folder is created instead of taking it over.
- The health check uses the port of the configuration in use, and fails the installation
  if the service does not answer. `-ListenPort` applies to a newly written configuration
  only.
- The installer records the configuration path in the program folder
  (`config-path.txt`); `Check-MyProxy.cmd` passes it as `--config`, so it works with a
  custom `-ProgramDataDir`.
- Uninstall removes the service, the logon task, running agents and the program folder, and
  reports what it kept; `-Purge` also removes configuration, logs and token caches.
  `-Purge` deletes a data folder only if it carries the installer's marker file, has a
  trusted owner and is not one of the refused locations; otherwise it is left in place
  and reported. Only the path that passed this check is listed and deleted.

### Behaviour changes to be aware of

- The service does not start with an `http://` upstream, with `verify_tls = false`, with a
  `listen_host` other than `127.0.0.1` (or `localhost`), or with a configuration that
  standard users can modify.
- Configuration values must have the type shown in `config.example.toml`: a quoted number
  or a quoted `"false"` is refused instead of being converted. A syntax error or a value
  of the wrong type ends the command with one line, `configuration refused: ...`, and exit
  code 2, like the other configuration refusals.
- Clients must send a loopback `Host` header with the listening port. Browser pages and
  extensions can no longer call the proxy.
- New `[proxy]` settings and defaults: `max_request_body_mb = 64`,
  `client_timeout_seconds = 60`, `client_body_timeout_seconds = 300`,
  `max_connections_per_user = 64`, `max_connections = 512`, `max_requests_per_user = 16`.
  `token_request_timeout_seconds` is now enforced.
- New agent error code `authority_unavailable` (passed on by the service with 401).
- New error responses: 400 `invalid_path`, `invalid_request_target`, `bad_request_body`;
  403 `host_not_allowed`, `origin_not_allowed`; 408 `request_timeout`;
  413 `request_too_large`; 429 `too_many_connections`, `too_many_requests`;
  502 `agent_bad_token`; 504 `agent_timeout`. A connection over `max_connections` is
  closed without a response.
- `/_proxy/health`, `/_proxy/whoami` and the 503 overload answer close the connection
  (`Connection: close`) when the request declared a body.
- A response that fails after its headers were sent ends with a dropped connection
  instead of a 502 appended to the stream.
- The installer refuses an existing, non-empty data folder without its marker file (other
  than the default folder), and `uninstall.ps1 -Purge` does not delete one. Both refuse a
  data folder path that contains `%` or that lies below a junction or link.
- The installer refuses a configuration with `listen_port = 0`.
- NSSM is required; `scripts/install-service-nssm.ps1`, `requirements-service.txt` and the
  `-SkipDependencyInstall` switch are removed. Installation requires a built wheel in
  `dist\` and a release folder that standard users cannot write.

### Tests and CI

- Unit and integration tests for the service, the agent pipe and the configuration, and a
  self-test for the installer helper functions (including the data folder checks and, when
  given a wheel, the configuration check the installer runs before it changes anything).
- CI builds the wheel, installs it into clean environments from the lock file, runs the
  tests against the installed package, audits the lock file, and parse-checks every script
  under Windows PowerShell 5.1 and PowerShell 7.
- A CI job runs the installer, the LocalSystem service, an agent under a standard user
  account and the uninstaller for real on a hosted runner, with made-up identifiers, a
  stand-in gateway on loopback and no sign-in. It checks the installed service, folders,
  access lists and logon task; that the service identifies callers under three accounts
  and reaches the standard user's agent; that other accounts cannot use or open that
  agent; the request gates; and what the default uninstall and `-Purge` remove and keep.
  The logon trigger, interactive sessions, sign-in and a forwarded request on an
  installed system are not part of it (see `docs/EDGE_CASES.md`).

## 0.1.0

- Initial release.
