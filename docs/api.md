# API reference

This is a practical endpoint index for operators. The web frontend uses these endpoints; paths and details may evolve between releases.

## Authentication

* When OIDC is enabled, all `/api/*` endpoints, including the WebSocket, require an authenticated session - except the machine-to-machine endpoints listed below.
* Optional OIDC role-based access control can further restrict authenticated users. `admin` users can access everything; `support` users can view operational dashboard/event data and manually ban/unban IPs.
* The machine-to-machine endpoints (`POST /api/ban`, `POST /api/unban`, `GET /api/healthcheck/callback`) are exempt from the session check and are authenticated through the `X-Callback-Secret` header instead.

## Input validation

Every endpoint that accepts an IP address validates it server-side with Go's `net.ParseIP` / `net.ParseCIDR`. Requests with invalid IPs receive `400 Bad Request`. This applies to the ban/unban callbacks, manual ban/unban from the dashboard, and the manual advanced-actions endpoint.

## Common headers

| Header | Purpose |
|--------|---------|
| `X-F2B-Server: <server-id>` | Selects the target server in multi-server setups, where applicable |

## Endpoints

### Server management

| Method and path | Description |
|-----------------|-------------|
| `GET /api/servers` | List configured servers |
| `POST /api/servers` | Create or update a server |
| `DELETE /api/servers/:id` | Delete a server |
| `POST /api/servers/:id/default` | Set a server as the default |
| `POST /api/servers/:id/test` | Test server connectivity without changing anything on the host |
| `POST /api/servers/:id/hostkey/accept` | Administrators only, SSH servers only: trust the changed host key. Body `{"fingerprint": "SHA256:..."}`; `409` with `messageKey: servers.errors.no_pending_host_key` when no key change is pending |
| `GET /api/ssh/keys` | List available SSH keys |

Each enabled server in `GET /api/servers` carries its state so the UI can flag a host that stopped protecting you, without waiting for a user to notice missing bans:

| Field | Meaning |
|-------|---------|
| `health.state` | `ok`, `busy` (a background change is running on this server), `degraded` (Fail2ban runs but callbacks cannot reach the UI), `down` (Fail2ban or the host is unreachable), or `unknown` (not probed yet) |
| `health.checkedAt` | Time of the last probe |
| `health.fail2banOk`, `health.callbackOk`, `health.error` | Probe details, administrators only. `callbackOk` is omitted when it does not apply, for example on local servers |
| `restartNeeded` | Configuration files are on the host, the last attempt to load them failed, and no retry is running; restarting Fail2ban applies them |
| `configSync` | Administrators only: `pending`, `phase` (`pending`, `written`, or `applied`), the last `error`, and the `lastAttempt`, `lastWritten`, and `lastApplied` times |

The UI probes every enabled server every 45 seconds. Read-only users receive only `health.state` and `health.checkedAt`.

### Jails and configuration

| Method and path | Description |
|-----------------|-------------|
| `GET /api/summary` | Dashboard summary: jails and counters; banned IP lists are loaded separately |
| `GET /api/jails/:jail/banned` | Paginated banned-IP list for one jail (`limit`, `offset`, optional `q` search; `limit` is 5 by default and 1000 at most) |
| `GET /api/jails/manage` | List jails with their enabled/disabled state |
| `POST /api/jails/manage` | Update the enabled/disabled state of a jail |
| `POST /api/jails` | Create a jail; the operation fails with `messageKey: jails.errors.already_exists` if the name is taken |
| `DELETE /api/jails/:jail` | Delete a jail |
| `GET /api/jails/:jail/config` | Read jail and filter configuration |
| `POST /api/jails/:jail/config` | Update jail and filter configuration |
| `POST /api/jails/:jail/logpath/test` | Test log path accessibility |
| `POST /api/jails/:jail/ban/:ip` | Ban an IP in a jail |
| `POST /api/jails/:jail/unban/:ip` | Unban an IP from a jail |
| `GET /api/ips/:ip/search` | Search every configured server for jails that currently ban this IP |

Requests that change a managed host run in the background: ban and unban, jail enable/disable, create, delete and configuration updates, filter create and delete, and the Fail2ban restart. See [Background operations](#background-operations).

`GET /api/ips/:ip/search` queries all connectors in parallel against the *live* Fail2ban state, not the stored event history, with a 15-second timeout per server. Response:

```json
{
  "ip": "203.0.113.10",
  "banned": true,
  "matches": [{ "serverId": "...", "serverName": "...", "jail": "sshd" }],
  "errors":  [{ "serverId": "...", "serverName": "...", "error": "..." }]
}
```

A server that is unreachable is reported in `errors` and does not fail the request.

`POST /api/jails/:jail/logpath/test` accepts an optional body `{"logpath": "..."}`; when omitted, the log path stored in the jail configuration is used. Paths separated by spaces or newlines are tested individually and each returns one result object:

| Field | Meaning |
|-------|---------|
| `logpath` | The path as configured |
| `resolved_path` | The path after variable and wildcard resolution |
| `found` | `true` when at least one matching file exists |
| `files` | The matched files |
| `error` | Non-empty when the test genuinely failed |
| `inaccessible` | `true` when the log directory could not be read by the connector's SSH user |
| `message` | Human-readable explanation, currently set for the `inaccessible` case |

`inaccessible: true` is a warning, not a failure: Fail2ban runs as root on the managed host and will read the path regardless, so the jail can still be enabled. The UI renders this state in yellow, distinct from the red not-found and error states.

### Events and analytics

| Method and path | Description |
|-----------------|-------------|
| `GET /api/events/bans` | List ban and unban events, paginated and filterable |
| `GET /api/events/bans/:id` | Read a single ban event, including the stored whois text and log lines |
| `DELETE /api/events/bans` | Delete all stored ban events |
| `GET /api/events/bans/countries` | Distinct country codes present in the stored events; populates the country filter |
| `GET /api/events/bans/stats` | Number of bans per server (`since`, `until` query parameters) |
| `GET /api/events/bans/insights` | Ban insights: country distribution and recurring IPs (`since`, `until`, `minCount`, `limit` query parameters; `limit` is 50 by default and 1000 at most, `recurringTotal` is the full number of recurring IPs) |
| `GET /api/events/bans/timeline` | Time-bucketed ban/unban counts for the insights timeline |
| `GET /api/events/bans/ips` | Per-IP ban aggregates for a time range |
| `GET /api/events/bans/ips/activity` | Per-IP activity periods, for the insights activity view |

**Range and filter parameters.** `timeline`, `ips`, and `ips/activity` accept `since` and `until` as RFC3339 timestamps. The default range is the last 8 hours (`until` = now, `since` = 8 hours earlier). All three also accept the filters `serverId`, `jail`, `country`, and `search`. An unparseable timestamp, or `until` not after `since`, returns `400`.

* `timeline` accepts an optional `bucket` in seconds. The server chooses the bucket size automatically and raises any override that would produce too many buckets. Response: `{ since, until, bucketSeconds, buckets, totals: { bans, unbans } }`.
* `ips` accepts `limit` (default `2000`, maximum `10000`) and returns `{ ips, total, truncated, since, until }`.
* `ips/activity` accepts `minOverlap` (default `3`) and returns `{ periods }`.

**Paging and search on `GET /api/events/bans`.** Text search uses an SQLite FTS5 index and falls back to `LIKE` matching if the index is unavailable. Result counts are capped server-side at 5000: a `total` of `5001` means "more than 5000 matches", not an exact count.

Stored events are pruned on a schedule; see [configuration.md](configuration.md#event-retention).

### Advanced actions

| Method and path | Description |
|-----------------|-------------|
| `GET /api/advanced-actions/blocks` | List permanent block records |
| `POST /api/advanced-actions/blocks` | Bulk permanent block for a list of IPs, used by the ban-insights modal |
| `DELETE /api/advanced-actions/blocks` | Delete all permanent block records |
| `POST /api/advanced-actions/manual` | Block or unblock one IP on the configured integration (`{"action": "block"\|"unblock", "ip": "..."}`) |

`POST /api/advanced-actions/blocks` takes `{"ips": ["203.0.113.10", "..."]}`, at most 500 addresses per request. It requires a configured and valid advanced-actions integration (MikroTik, pfSense, OPNsense, or UniFi Network); otherwise it returns `400`. Duplicates are removed while preserving order, and loopback, link-local, multicast, unspecified, and private addresses are skipped. After five consecutive identical integration errors the run aborts and the remaining addresses are returned with status `aborted`.

Response: `{ "results": [{ "ip", "status", "message" }], "summary": { "requested", "blocked", "alreadyBlocked", "skipped", "invalid", "failed", "aborted" } }`, where `status` is one of `blocked`, `already_blocked`, `skipped_private`, `invalid`, `error`, or `aborted`. `summary.requested` counts the addresses left after deduplication.

Permanent blocks always target single addresses. Every path (manual, bulk, and the automatic threshold) refuses CIDR ranges and refuses to block private or reserved addresses, so a typo cannot lock out your own network. Unblocking accepts any single address, so older entries can still be removed.

### Settings

| Method and path | Description |
|-----------------|-------------|
| `GET /api/settings` | Read the current application settings |
| `POST /api/settings` | Update application settings |
| `POST /api/settings/test-email` | Send a test email (Email provider); `400` with `messageKey: settings.errors.smtp_not_configured` when destination, SMTP host, or sender is missing |
| `POST /api/settings/test-webhook` | Send a test webhook payload (Webhook provider) |
| `POST /api/settings/test-elasticsearch` | Write a test event to the Elasticsearch data stream |

The settings payload includes the alert provider configuration (`alertProvider`, `webhook`, and `elasticsearch` fields). See [alert-providers.md](alert-providers.md) for the full provider documentation. Servers are not part of the settings payload; manage them through `/api/servers`.

`POST /api/settings` saves the settings and queues a configuration sync for every server. It does not wait for the servers to apply the change; follow the progress in the operation toasts or under **Manage servers**. The response carries:

| Field | Meaning |
|-------|---------|
| `warnings` | Per-server error messages for syncs that could not be queued |

When the SMTP connection uses login credentials without TLS to a non-local relay, the test email still goes out, but the response adds `warning` and `warningKey: settings.email.warning_plaintext_auth`.

### Filter management

| Method and path | Description |
|-----------------|-------------|
| `GET /api/filters` | List available filters |
| `GET /api/filters/:filter/content` | Read filter file content |
| `POST /api/filters` | Create a filter; the operation fails with `messageKey: filters.errors.already_exists` if the name is taken |
| `POST /api/filters/test` | Test a filter regex against log lines. Send `"verbose": true` to list the IP and time of every match; the response repeats `verbose`, and `false` means that the agent is too old |
| `DELETE /api/filters/:filter` | Delete a filter |

### Service control

| Method and path | Description |
|-----------------|-------------|
| `POST /api/fail2ban/restart` | Apply pending configuration, validate it, then restart or reload Fail2ban |

The restart runs as a [background operation](#background-operations). It fails with `messageKey: servers.errors.config_not_applied` when the configuration never reached the host or fails `fail2ban-client -t`. Restarting into a broken configuration would stop Fail2ban from protecting the host. The operation result carries `mode`, which is `restart` or `reload`: hosts without a usable service manager are reloaded instead.

### Background operations

Changes to jails, filters, bans, and the Fail2ban service do not block the request. Each server has its own queue, so a long change on one host, such as unbanning a whole jail, does not delay the others.

| Method and path | Description |
|-----------------|-------------|
| `GET /api/operations` | List recent operations (optional `serverId`, at most 200) |
| `GET /api/operations/:id` | Read one operation |
| `POST /api/operations/:id/cancel` | Cancel an operation that is still queued; `409` once it runs. Administrators can cancel any operation, users with ban permission only their ban and unban operations |

A request that starts an operation returns `202 Accepted` with a `Location: /api/operations/<id>` header and `{ "operation": { ... } }`. Poll `GET /api/operations/:id`, or listen for `operation` messages on the WebSocket, until `state` is `succeeded`, `failed`, or `cancelled`. Error details such as `messageKey` are in `operation.result`.

| Field | Meaning |
|-------|---------|
| `id`, `serverId`, `kind`, `target` | What runs where, for example `kind: jail.config` on `target: sshd` |
| `state` | `queued`, `running`, `reconciling` (the outcome is unknown and the UI is checking the host), `succeeded`, `failed`, or `cancelled` |
| `phase`, `message`, `queuePosition` | Progress shown in the operation toasts |
| `result`, `error` | Outcome of a finished operation |
| `createdAt`, `startedAt`, `updatedAt`, `finishedAt` | Timestamps |

To make a retry safe, send an `Idempotency-Key` header. A second request with the same key does not start the change twice; a key that was already used for a different request returns `409`.

### Threat intelligence

| Method and path | Description |
|-----------------|-------------|
| `GET /api/threat-intel/:ip` | Query the configured threat-intel provider (AlienVault OTX or AbuseIPDB) for an IP |

Behavior:

* Validates `:ip` server-side.
* Requires a threat-intel provider to be enabled in settings (`alienvault` or `abuseipdb`); returns `409` when the provider is `none`.
* Uses a provider+IP cache (30 minutes) and retry/backoff handling for upstream `429` responses.
* May include an `X-Threat-Intel-Cache: hit|stale` response header.

See [threat-intel.md](threat-intel.md) for setup and full behavior.

### Version

| Method and path | Description |
|-----------------|-------------|
| `GET /api/version` | Running version, with an optional update check (GitHub request when `UPDATE_CHECK` is enabled) |

### Health check

| Method and path | Description |
|-----------------|-------------|
| `GET /healthz` | Liveness probe for container runtimes and load balancers; returns `200 ok` and nothing else |
| `GET /api/healthcheck/callback` | Validates the `X-Callback-Secret` header without side effects and returns `{"ok": true}` |

`/healthz` needs no session and answers both at `/healthz` and at `<BASE_PATH>/healthz`, so a probe does not need to know the base path. It reports only that the UI process serves HTTP; the state of each managed server is in `GET /api/servers`.

The UI's server monitor calls `/api/healthcheck/callback` from each SSH host, through the reverse tunnel when one is enabled, to prove that ban events can reach the UI. The [fail2ban-ui-agent](https://github.com/swissmakers/fail2ban-ui-agent) uses it the same way. Like `/api/ban` and `/api/unban`, it is exempt from the OIDC session check and is protected only by the callback secret. A missing, unconfigured, or mismatched secret returns `401`.

### WebSocket

| Method and path | Description |
|-----------------|-------------|
| `GET /api/ws` | WebSocket upgrade endpoint |

The connection streams real-time events to the frontend:

| Message type | Description |
|--------------|-------------|
| `heartbeat` | Periodic health check, about every 30 seconds |
| `console_log` | Redacted console log lines, sent only to administrators when console output is enabled; debug mode adds diagnostic detail |
| `ban_event` | Real-time ban event broadcast |
| `unban_event` | Real-time unban event broadcast |
| `ban_event_update` | Enrichment update for an event that was already delivered, sent once the asynchronous Whois/GeoIP lookup completes |
| `server_health` | A server's health state changed: `{"serverId", "state", "checkedAt"}`, without error text so every viewer can receive it |
| `operation` | Progress of a background change; read-only users receive it without diagnostics |
| `snapshot_update` | A server's cached dashboard data changed: `{"serverId", "data"}` |
| `toast` | Transient notice, for example a failed alert delivery: `{"level", "message", "time"}` |

All message types are carried on the single `/api/ws` connection; there is no second WebSocket endpoint. `ban_event_update` is emitted after the callback response has already been returned: the event is stored and broadcast immediately, while the Whois and GeoIP lookups, which can take several seconds, run in the background. When they finish, the enriched record is broadcast, with the `whois` and `logs` fields stripped from the payload, so the frontend can merge the resolved country into the row it is already displaying.

The WebSocket enforces a same-origin policy through the `Origin` header and requires authentication when OIDC is enabled.

### Callbacks (Fail2ban actions)

| Method and path | Description |
|-----------------|-------------|
| `POST /api/ban` | Receive a ban notification from Fail2ban |
| `POST /api/unban` | Receive an unban notification from Fail2ban |

Callbacks require:

* Header: `X-Callback-Secret: <secret>`
* JSON body fields (typical): `serverId`, `ip`, `jail`, `hostname`, `failures`, `logs`

Clients may also send `X-Callback-Event-ID` (at most 128 bytes). Reuse the same ID when retrying the same event. IDs are unique per server while their event records are retained: repeated delivery returns success without storing, broadcasting, or alerting twice. Reusing an ID for a different IP, jail, or event type is rejected. Clients without this header retain the original behavior, with each request stored independently. A database write failure returns `500`, so the sender can retry. Generated Fail2ban actions supply an ID and retry transient delivery failures up to twice.

All IPs in callback payloads are validated before processing. After validation, the callback triggers:

1. Event storage in the database
2. WebSocket broadcast to connected clients
3. Alert dispatch to the configured provider (Email, Webhook, or Elasticsearch), if alerts are enabled and the country filter matches

### Authentication routes (OIDC)

| Method and path | Description |
|-----------------|-------------|
| `GET /auth/login` | Initiate the OIDC login flow |
| `GET /auth/callback` | OIDC provider callback |
| `GET /auth/logout` | Log out and clear the session |
| `GET /auth/status` | Check authentication status and read the current user |
