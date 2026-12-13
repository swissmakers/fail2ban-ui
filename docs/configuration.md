# Configuration reference

This document describes the runtime settings and related operational behavior. Most options are configured in the UI and stored in the database; environment variables override behavior where applicable.

## Network and listener settings

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `8080` | HTTP listen port |
| `BIND_ADDRESS` | `0.0.0.0` | Listen address. Use `127.0.0.1` when a local reverse proxy fronts the UI. |

Example:

```bash
-e PORT=3080 -e BIND_ADDRESS=127.0.0.1
```

For production reverse proxy patterns, see [reverse-proxy.md](reverse-proxy.md).

## HTTP base path (subpath deployment)

| Variable | Default | Description |
|----------|---------|-------------|
| `BASE_PATH` | unset (`/`) | Optional URL path prefix under which the application is served. Environment-only; not configurable in the UI. |

With `BASE_PATH=/myf2b`, the UI, static files, API, WebSocket, and OIDC routes are reachable under `https://host/myf2b/...`.

Rules:

* Use a single leading slash and no trailing slash: `/myf2b`, not `myf2b/`.
* When set, the application is served only under that prefix. Visiting `/` redirects to `{BASE_PATH}/`; non-prefixed paths are not served.
* The reverse proxy must forward requests *with* the path prefix to Fail2ban-UI and must not strip it. See [reverse-proxy.md](reverse-proxy.md).

When `BASE_PATH` is set, align the related URLs:

* `CALLBACK_URL` must include the prefix, for example `https://fail2ban.example.com/myf2b` (no trailing slash).
* `OIDC_REDIRECT_URL` must include the prefix, for example `https://fail2ban.example.com/myf2b/auth/callback`.

## Callback URL and secret (Fail2ban to Fail2ban-UI)

Fail2ban-UI receives ban and unban callbacks at:

* `POST {BASE_PATH}/api/ban` (`POST /api/ban` by default)
* `POST {BASE_PATH}/api/unban` (`POST /api/unban` by default)

| Variable | Description |
|----------|-------------|
| `CALLBACK_URL` | URL reachable from every managed Fail2ban host: `http(s)://host[:port][/path]`, with `BASE_PATH` if used. No trailing slash. Only letters, digits and `. _ ~ / -` are allowed, because the value is written into a command that Fail2ban runs as root. |
| `CALLBACK_SECRET` | Shared secret validated through the `X-Callback-Secret` header. If unset, Fail2ban-UI generates one on first start. Printable ASCII without spaces, quotes, `\`, `` ` ``, `$`, `%`, `<` or `>`. |
| `CALLBACK_INSECURE_TLS` | Default `false`. When `true` (or `1`/`yes`/`on`), the `curl` command in the generated ban action skips TLS certificate verification (`-k`) for an `https://` callback URL. Only enable this if the UI uses a self-signed certificate that the managed hosts do not trust. |

> **Upgrade note:** older releases always passed `-k` for `https://` callback URLs. TLS verification is now on by default because the callback carries the shared secret. If your UI runs with a self-signed certificate, either install the certificate on every managed host or set `CALLBACK_INSECURE_TLS=true`, otherwise ban callbacks will fail silently after upgrading. The regenerated action file is pushed to managed hosts automatically at startup.

Example:

```bash
-e CALLBACK_URL=http://10.88.0.1:3080 \
-e CALLBACK_SECRET='replace-with-a-random-secret'
```

With a subpath:

```bash
-e BASE_PATH=/myf2b \
-e CALLBACK_URL=https://fail2ban.example.com/myf2b \
-e CALLBACK_SECRET='replace-with-a-random-secret'
```

### Reverse SSH tunnel for callbacks

SSH-connected servers can turn on **Enable reverse tunnel for events** in the server form under **Manage servers**. The UI then opens a reverse tunnel (`ssh -R <tunnel port>:localhost:<server port>`) alongside the SSH control connection so callbacks reach the UI even when the managed host cannot connect to it directly (NAT, firewall, isolated DMZ without outbound access). Two ports are involved: the **Tunnel port** is where the remote host listens locally for the fail2ban callbacks, and the **Server port** (**Settings -> General**) is where the UI's HTTP API listens -> the tunnel carries connections from the former to the latter.

Each server has its own tunnel port setting. Leave it empty to use the UI bind port (`PORT`, default 8080). If set, it must be between 1024 and 65535. Choose a free port on the remote host. The UI uses `ExitOnForwardFailure=yes`, so an occupied port or rejected forwarding request fails the tunnel connection and produces an operational warning. The tunnel port only affects the remote side; the tunnel always forwards to the UI's configured server port, so a custom tunnel port does not need to match it.

For tunneled servers, the UI writes `http://localhost:<tunnel port><BASE_PATH>` into the remote action file, so callbacks travel through the tunnel regardless of the global `CALLBACK_URL`. For example, `BASE_PATH=/myf2b` produces `http://localhost:8080/myf2b/api/ban`. Mixed setups can keep `CALLBACK_URL` pointing at a public address for directly reachable servers while tunneled servers use the loopback URL. Plain `http` is correct inside the tunnel: the transport is already SSH-encrypted, so `CALLBACK_INSECURE_TLS` is irrelevant for tunneled servers.

Every 45 seconds the UI checks the SSH master and requests the authenticated callback health endpoint from the remote host through the tunnel. A live SSH session alone does not count as a healthy callback path. Dead connections and failed forwarding paths trigger reconnection; HTTP authentication or routing errors mark the server **Degraded**. Changing the host, SSH user, key path, SSH port, or tunnel settings replaces the old control connection.

### Keeping managed configuration current

The UI synchronizes callback configuration and managed `jail.local` defaults on startup and when their settings change. For SSH and local servers, it stages file replacements in the destination directory and keeps the preceding content in a private `.f2bui.bak` file. An identical retry preserves that backup. An unreadable file is treated as an error, and a user-owned `jail.local` is left intact. Action files are written under the host's Fail2ban configuration root, including `/config/fail2ban` on containerised hosts.

The UI runs `fail2ban-client -t` before it reloads Fail2ban after a configuration push or a restart request, on local and SSH servers and on agents from version 0.2. A successful write does not clear pending work: validation and reload must also succeed. Failed operations remain pending, even with no browser open: the first retry runs after 45 seconds, then the interval doubles up to 15 minutes. Before a change, the UI saves a recovery copy of the jail, filter, and action files under `.fail2ban-ui-operations/backups` in the Fail2ban configuration root and restores it when the change fails validation. On SSH hosts this step needs `python3`. Startup reconstructs desired configuration from saved settings. Administrators can see pending work and the last error under **Manage servers**. Reading SSH jail status also detects action-file drift, and agents report a missing or outdated callback registration; both trigger a repair, at most once every 5 minutes per server.

When the files reached a host, the last attempt to load them failed, for example because the service was stopped, and no retry is running, the server shows **Restart required**. **Restart Fail2ban** first re-applies pending configuration and validates it. The UI refuses the restart when validation fails, because restarting into a broken configuration would leave the host unprotected.

### Server health

The same 45-second monitor probes every enabled server, so a host that stopped protecting you is visible without waiting for missing bans:

| Server type | Healthy when |
|-------------|--------------|
| Local | `fail2ban-client ping` answers |
| SSH | Fail2ban answers, and `curl` on the host reaches `/api/healthcheck/callback` with the callback secret |
| Agent | The agent reports ready, and its callback registration matches this server entry |

The result appears as **Healthy**, **Degraded**, or **Down** next to the server name and updates live. While a background change runs, the server shows **Busy applying changes**. See [troubleshooting.md](troubleshooting.md#a-server-shows-degraded-or-down) for what each state means.

Generated callbacks use bounded curl retries and a stable event ID for each delivery attempt. The UI deduplicates retries in SQLite before broadcasting events or dispatching alerts, and returns an error if event storage fails. There is no durable callback queue on the managed host: events can still be lost during an outage that lasts beyond the retry window.

## Privacy and telemetry controls

| Variable | Description |
|----------|-------------|
| `DISABLE_EXTERNAL_IP_LOOKUP=true` | Disables the external public-IP lookup used for display in the UI |
| `UPDATE_CHECK=false` | Disables the GitHub release update check |

## Appearance (light and dark mode)

Each user chooses the appearance under **Settings > General > Appearance**:

| Choice | Behavior |
|--------|----------|
| System | Follows the light or dark setting of the device. This is the default. |
| Light | Always uses the light design. |
| Dark | Always uses the dark design. |

The choice is saved in the browser, so it applies per browser and not per account or server. The Middle-earth (LOTR) mode always uses its dark design.

The `AUTODARK` environment variable of earlier versions is ignored. Remove it from your compose file.

## Container runtime marker

| Variable | Default | Description |
|----------|---------|-------------|
| `CONTAINER` | set to `true` in the official image | Marks a containerized run. It is set by the Dockerfile - do not set or unset it manually. When present, the UI reads and writes SSH private keys and `known_hosts` under `/config/.ssh` instead of `$HOME/.ssh`. The SSH connector always uses `StrictHostKeyChecking=accept-new` with the `known_hosts` file next to the configured key, with or without this variable. |

## Fail2ban configuration migration

| Variable | Description |
|----------|-------------|
| `JAIL_AUTOMIGRATION=true` | Experimental migration from a monolithic `jail.local` to `jail.d/*.local`. On production systems, migrate manually instead. |

## Global Fail2ban defaults (UI-managed)

Configure under **Settings -> Fail2ban defaults**. These values are written to the `[DEFAULT]` section of the managed `jail.local` and pushed to every managed host:

* `bantime`, `findtime`, `maxretry`, `ignoreip`, `banaction` / `banaction_allports`, firewall `chain`
* Bantime increment escalation (**Escalate repeat offenders**; its options appear while it is on and are only emitted when set):
  * `bantime.rndtime`  -  random jitter added to escalating bans
  * `bantime.maxtime`  -  cap for escalating bans (e.g. `5w`)
  * `bantime.factor`  -  escalation multiplier (Fail2ban default: `1`)
  * `bantime.overalljails`  -  count repeat offenses across all jails instead of per jail

Duration fields accept plain seconds or Fail2ban time suffixes (`3600`, `48h`, `5w`, `1d 12h`). `bantime` additionally accepts `-1` for permanent bans.

Changing `banaction`, `banaction_allports`, or `chain` restarts every jail with `fail2ban-client reload --restart`, because a plain reload cannot replace the ban action of a running jail. Fail2ban removes each active ban with the old action and restores it from its database with the new one. The UI asks for confirmation first: with many active bans this takes a while, and Fail2ban does not answer the UI until it finishes. Actions without a bulk flush, such as `firewallcmd-rich-rules`, remove bans one at a time and can take hours for thousands of bans.

### Extending the ignore list for a separate jail only

Fail2ban reads `jail.d/*.conf` before the managed `jail.local` and `jail.d/*.local` after it, so a `[DEFAULT] ignoreip` in `jail.d` does not merge with the UI list. In a `.conf` file it is overridden, and in a `.local` file it replaces the UI list when used here the same `ignoreip`.

So the solution to do this is to add entries via `ignoreip_extra` in a `jail.d/*.local` file. The managed `jail.local` appends it then to the `ignoreip`. For example:

```ini
# jail.d/apache-badbots.local
[apache-badbots]
enabled = true
ignoreip_extra = 203.0.113.10
..
port     = http,https
logpath  = /var/log/httpd/*access_log
```

This will then extend the ignoreip-list for that jail only instead of the global ignoreip list. Check the effective list per jail with `fail2ban-client get <jail> ignoreip`.

## Alert settings (UI-managed)

Configure under **Settings -> Alerts**:

* **Alerts for bans** and **Alerts for unbans**
* **Alert countries**
* **Maximum log lines**
* **Alert provider**: **Email (SMTP)**, **Webhook**, or **Elasticsearch**, with the connection settings of the selected provider. These appear only while **Alerts for bans** or **Alerts for unbans** is on.

The GeoIP provider is under **Settings -> Data and enrichment**, field **GeoIP provider**.

> **Privacy note on the `builtin` GeoIP provider:** it resolves countries via the free ip-api.com service, which means every enriched (banned) IP address is sent to a third party  -  and the free tier only supports plain HTTP, so the queries travel unencrypted. For privacy-sensitive deployments use the MaxMind provider with a local GeoLite2 database instead.
>
> The `internetdata` provider also sends each enriched address to a third party, [InternetData](https://internetdata.io), but over HTTPS and with no account needed.

For provider behavior and payloads, see [alert-providers.md](alert-providers.md) and [webhooks.md](webhooks.md).

## Event retention

Configure under **Settings -> Data and enrichment**, field **Event retention (days)**.

| Setting | JSON field | Default | Range |
|---------|-----------|---------|-------|
| Event retention (days) | `eventRetentionDays` | `180` | `0` - `36500` |

Ban and unban events older than the configured number of days are deleted from the SQLite database. Pruning runs once at startup and then every 24 hours; the number of deleted rows is written to the application log (`Pruned N ban events older than D days`).

Set the value to `0` to keep events forever. The database then grows without bound on busy hosts: `ban_events` is by far the largest table, so only do this if you actively need long-term history and monitor disk usage.

Notes:

* Retention only affects `ban_events`. Permanent-block records are never pruned automatically; clear them with **Clear** in the **Permanent block log** under **Settings -> Advanced actions**, or through `DELETE /api/advanced-actions/blocks`.
* After a prune the write-ahead log is checkpointed and truncated, but the main database file keeps its allocated size. Run `VACUUM` manually, with the service stopped, if you need to reclaim disk space after shrinking the retention window.

## Threat intelligence settings (UI-managed)

Configure under **Settings -> Data and enrichment**, field **Threat intelligence provider**:

* `threatIntel.provider`: `none`, `alienvault`, or `abuseipdb`
* `threatIntel.alienVaultApiKey` (for `alienvault`)
* `threatIntel.abuseIpDbApiKey` (for `abuseipdb`)

Runtime behavior:

* Queries run server-side through `GET /api/threat-intel/:ip`.
* Successful responses are cached for 30 minutes per provider and IP.
* An upstream `429` triggers a retry window with backoff and stale-cache fallback.

See [threat-intel.md](threat-intel.md) for details.

## OIDC authentication

The login uses the authorization code flow with PKCE (S256, RFC 7636) on top of the client secret and `state`. Keycloak, Authentik and Pocket ID all support PKCE, so the provider can be set to require it; in Keycloak that is the client's *Proof Key for Code Exchange Code Challenge Method* = `S256`.

Required when OIDC is enabled:

| Variable | Description |
|----------|-------------|
| `OIDC_ENABLED=true` | Enables OIDC authentication |
| `OIDC_PROVIDER` | `keycloak`, `authentik`, `pocketid`, or `generic` |
| `OIDC_ISSUER_URL` | Issuer URL; must match the provider's discovery document |
| `OIDC_CLIENT_ID` | Client ID configured at the provider |
| `OIDC_CLIENT_SECRET` | Client secret |
| `OIDC_REDIRECT_URL` | `https://<ui-host>{BASE_PATH}/auth/callback`, for example `https://<ui-host>/myf2b/auth/callback` with `BASE_PATH=/myf2b` |

Login works with any provider that publishes a standard OpenID Connect discovery document. `OIDC_PROVIDER` only decides how the UI logs you out at the provider. Use `generic` for providers other than Keycloak, Authentik, and Pocket-ID, for example Casdoor, Zitadel, or Dex. With `generic`, the UI takes the `end_session_endpoint` from the discovery document. If the provider does not publish one, logout only ends the session in the UI. In that case set `OIDC_LOGOUT_URL`.

Common optional variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `OIDC_SCOPES` | `openid,profile,email` | Requested scopes, comma-separated |
| `OIDC_SESSION_SECRET` | auto-generated | Session signing secret; 32 or more bytes recommended |
| `OIDC_SESSION_MAX_AGE` | `3600` | Session lifetime in seconds |
| `OIDC_USERNAME_CLAIM` | `preferred_username` | Claim used as the display username |
| `OIDC_SKIP_VERIFY` | `false` | Skips TLS verification toward the provider. Development only. |
| `OIDC_SKIP_LOGINPAGE` | `false` | Skips the UI login page and redirects to the provider directly |
| `OIDC_CLIENT_SECRET_FILE` | `/config/keycloak-client-secret` | Only consulted when `OIDC_CLIENT_SECRET=auto-configured`: the client secret is read from this file instead of the environment, for example `/config/keycloak-client-secret`. Startup fails if the file cannot be read. |
| `OIDC_LOGOUT_URL` | auto-derived | Provider end-session endpoint, used after the local session is cleared. When unset, the UI derives it from `OIDC_ISSUER_URL` per provider, so set it only when your provider needs a different URL. Example: `https://keycloak.example.com/realms/your-realm/protocol/openid-connect/logout` |

OIDC role-based access control is optional. When no role variables are set, every authenticated OIDC user keeps the previous full-access behavior.

| Variable | Default | Description |
|----------|---------|-------------|
| `OIDC_ROLE_CLAIM` | `groups` | Claim containing roles/groups. Dot paths are supported, for example `realm_access.roles` for Keycloak. |
| `OIDC_ADMIN_ROLES` | empty | Comma-separated OIDC role/group names that grant full admin access. |
| `OIDC_SUPPORT_ROLES` | empty | Comma-separated OIDC role/group names that grant support access: dashboard/event reads plus manual ban/unban. |

Provider notes:

* **Keycloak**: allow the redirect URI `{BASE_PATH}/auth/callback` (or `/auth/callback` at root) and the post-logout redirect `{BASE_PATH}/auth/login`.
* **Authentik / Pocket-ID**: the redirect URI must match exactly, including any `BASE_PATH` prefix.

A ready-to-run OIDC test environment is available under [development/oidc/README.md](../development/oidc/README.md).

## Email template style

The `emailStyle` environment variable selects the template of alert and test emails (Email provider only):

| Value | Description |
|-------|-------------|
| unset or `emailStyle=modern` | The default template with a colored header, unchanged from earlier releases |
| `emailStyle=classic` | The older classic template |
| `emailStyle=minimal` | A plain template without background colors or images. Sent as `multipart/alternative` with a plain text part, shows the key WHOIS fields above the full record, and ends with a footer that names the sending instance. |

See [alert-providers.md](alert-providers.md#email-templates) for details.
