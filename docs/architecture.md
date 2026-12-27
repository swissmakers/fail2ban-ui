# Architecture

Fail2ban-UI is a single Go binary that provides centralized management for one or more Fail2ban instances. It does not replace Fail2ban: every ban decision is still made by the Fail2ban daemon on the individual host. The UI adds a management layer on top of it.

The application consists of the following parts:

- An HTTP API and embedded web frontend, served by a Gin HTTP server
- A WebSocket hub for real-time event delivery to the browser
- An embedded SQLite database for server definitions, settings, ban history, and permanent block records
- A connector manager that talks to the managed Fail2ban instances
- Optional integrations: alert providers, GeoIP/Whois enrichment, and edge firewall actions

## Views of the architecture

This document describes the system in separate views, so that each diagram answers one question:

| View | Question it answers | Where |
|------|---------------------|-------|
| System overview | Which systems exist and who talks to whom? | [Diagram below](#system-overview) |
| Components | What is inside the Fail2ban-UI binary? | [Backend components](#backend-components) |
| Behavior | What happens, and in which order, when a ban occurs or a configuration changes? | [Data flows](#data-flows) |
| Deployment | Which ports and credentials does each connection need? | [Network requirements](#network-requirements) |

### System overview

[![How Fail2ban-UI works](diagrams/architecture.drawio.svg)](diagrams/architecture.drawio.svg)

The editable source of the diagram is [diagrams/architecture.drawio](diagrams/architecture.drawio).

## Design principles

- **Two independent paths.** Management commands flow from the UI to Fail2ban (control path). Ban and unban events flow from Fail2ban to the UI (event path). The two directions use different transports and different authentication (also varies per connector).
- **No required inbound ports on managed hosts beyond what already exists.** The SSH connector reuses `sshd`. The agent connector exposes a single HTTP endpoint. The local connector uses the Fail2ban Unix socket.
- **Validate at the boundary.** Every IP address and CIDR received from the API or a callback is parsed with `net.ParseIP` / `net.ParseCIDR` before it reaches a shell command, an SSH session, or a firewall integration. Identifiers passed to integrations are sanitized.
- **State lives in one place.** All persistent state is kept in the embedded SQLite database under the configuration directory. A backup of that directory is a complete backup of the UI.

## Connectors

A *connector* is the mechanism the UI uses to control a single Fail2ban instance. Each managed server is configured with exactly one connector type. The connector is selected per request through the `X-F2B-Server` HTTP header.


| Connector | Transport                                                                             | Typical use                                                                   | Requirements on the managed host                                                                                   |
| --------- | ------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Local     | Unix socket and direct file access                                                    | Fail2ban runs on the same host as the UI                                      | Read/write access to `/var/run/fail2ban/fail2ban.sock` and `/etc/fail2ban`; read access to the monitored log files |
| SSH       | SSH with key-based authentication; optional reverse tunnel (`-R`) for the event path  | Remote hosts where installing additional software is not wanted               | A POSIX shell, `python3`, `jq` and `curl`, plus a dedicated service account with `sudo fail2ban-client `* and `sudo systemctl restart fail2ban` |
| Agent     | HTTP to the [fail2ban-ui-agent](https://github.com/swissmakers/fail2ban-ui-agent) API | Environments where SSH access from the UI host is not desired or not possible | The agent service, with local access to the Fail2ban socket and configuration                                      |


All three connectors implement the same operations: reading the jail summary and banned IPs, banning and unbanning addresses, reading and writing jail and filter configuration, testing filters and log paths, creating and deleting jails, and restarting or reloading Fail2ban.

When a new server is added, the connector also installs the callback action (`ui-custom-action.conf`) into `action.d` under the host's own Fail2ban configuration root, so that the Event path works without manual configuration. The connector reinstalls it on start and whenever the callback URL or secret changes, and repairs it when it finds the file out of date.

## Data flows

### Control path -- Fail2ban-UI to Fail2ban

Management operations originate from the REST API and are executed by the connector assigned to the target server. Changes that touch a managed host run in the background, in one queue per server, so the dashboard stays usable while a long change is in progress.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Operator (browser)
    participant UI as Fail2ban-UI
    participant Conn as Connector (local, SSH or agent)
    participant F2B as Fail2ban on the managed host

    Admin->>UI: Save jail or filter change
    UI-->>Admin: Accepted, change queued for this server
    UI->>Conn: Keep a recovery copy, then write the new configuration
    Conn->>F2B: Write files
    UI->>Conn: Validate the complete configuration
    alt Configuration is valid
        UI->>Conn: Reload Fail2ban
        Conn->>F2B: fail2ban-client reload
        UI->>Conn: Verify the resulting jail state
        UI-->>Admin: Progress and result over WebSocket
    else Validation fails
        UI->>Conn: Restore the recovery copy
        UI-->>Admin: Error with the reason, previous configuration still active
    end
```

The connectors differ only in the transport:

- **Local** invokes `fail2ban-client` against the Unix socket and edits configuration files directly on the filesystem.
- **SSH** opens a session as the configured service account and runs `sudo fail2ban-client`; configuration files are transferred over the same SSH connection.
- **Agent** issues HTTP requests to the agent API (for example `POST /v1/jails/:jail/ban`); the agent performs the socket and file operations locally. The agent URL accepts either a bare host (defaults to `http://<host>:9700`, the agent's native port) or a full `http(s)://` URL, which is used exactly as entered - so an agent behind a reverse proxy on a standard port works with, for example, `https://fail2ban-agent.example.com/`.

### Event path -- Fail2ban to Fail2ban-UI

Each managed Fail2ban instance carries a custom action, `ui-custom-action.conf`, attached to its jails. On every ban and unban, the action sends an HTTP `POST` to the UI callback endpoint:

```
POST <callback-url>/api/ban     (or /api/unban)
X-Callback-Secret: <configured secret>
Content-Type: application/json

{ "serverId": "...", "ip": "...", "jail": "...", "hostname": "...", "failures": ..., "logs": [...] }
```

```mermaid
sequenceDiagram
    autonumber
    participant F2B as Fail2ban on the managed host
    participant UI as Fail2ban-UI
    participant DB as SQLite
    participant Browser as Open browsers
    participant FW as Edge firewall
    participant Alert as Alert provider

    F2B->>UI: POST /api/ban with X-Callback-Secret (IP, jail, log lines)
    UI->>UI: Check secret, validate IP, resolve server
    UI->>DB: Store event once (deduplicated by event ID)
    UI-->>Browser: ban_event over WebSocket
    opt Recurring-offender threshold reached
        UI->>FW: Add permanent block
    end
    UI-->>F2B: 200 OK
    par In the background
        UI->>UI: Whois and GeoIP enrichment
        UI->>DB: Update stored event
        UI-->>Browser: ban_event_update
        UI->>Alert: Email, Webhook or Elasticsearch
    end
```

The backend processes each callback in the following order:

1. Validate the `X-Callback-Secret` header. Requests with a missing or invalid secret are rejected with `401` and are not processed further.
2. Validate the IP address.
3. Resolve the originating server from `serverId` or, as a fallback, the reported hostname, and enrich the event with GeoIP and Whois data, if enrichment is enabled.
4. Store the event in the `ban_events` table.
5. Broadcast the event (`ban_event` or `unban_event`) to all connected WebSocket clients.
6. Dispatch alerts to the configured providers, subject to the per-event and country filters.
7. Evaluate advanced ban actions. If a recurring-offender threshold is reached, the address is pushed as a permanent block to the configured edge firewall (MikroTik, pfSense, OPNsense, or UniFi Network) and recorded in `permanent_blocks`.
8. Return `200 OK`.

Steps 3, 6, and 7 are partially asynchronous. The callback returns `200 OK` as soon as the event has been stored and broadcast; Whois and GeoIP enrichment and alert dispatch continue in a background goroutine. When enrichment completes, the stored row is updated and a `ban_event_update` message is broadcast so already-rendered rows pick up the resolved country.

For SSH servers with **Reverse tunnel** turned on, the action posts to `http://localhost:<tunnel port><BASE_PATH>` instead of the global `CALLBACK_URL`. Every 45 seconds the UI checks the SSH master and the authenticated callback endpoint through the forward, reconnecting broken tunnels. The same monitor probes the health of every enabled server, pushes state changes over the WebSocket, and retries pending config writes, validation, and reloads. Callback event IDs deduplicate repeated delivery in SQLite before broadcasts and alerts. See [configuration.md](configuration.md#reverse-ssh-tunnel-for-callbacks).

**Note:** The callback endpoints (`/api/ban`, `/api/unban`) are intentionally reachable without an OIDC session, because they are called by machines, not by users. They are protected exclusively by the callback secret. Treat the secret like a credential and only transport callbacks over TLS or a trusted network.

### Browser to Fail2ban-UI

The browser communicates with the backend over HTTPS (REST) and a WebSocket connection (`GET /api/ws`):

- When OIDC is enabled, the index page, all `/api/*` routes except the callbacks, and the WebSocket upgrade require an authenticated session. The login flow (`/auth/login`, `/auth/callback`, `/auth/logout`, `/auth/status`), the `/healthz` liveness probe, and static assets remain public.
- The WebSocket hub validates the `Origin` header against the request `Host` and rejects cross-site connections. Connected clients receive `heartbeat` (about every 30 seconds), `ban_event`, `unban_event`, `ban_event_update`, `server_health`, `operation`, `snapshot_update`, and `toast` messages. Only administrators receive redacted `console_log` messages. Enrichment updates carry Whois/GeoIP results for an event that was already broadcast, so the browser can fill in the country without refetching.

## Backend components


| Component             | Responsibility                                                                                                                                                                    |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| REST API (`/api`)     | Server management, jail and filter configuration, ban/unban actions, settings, event queries and insights, data management (clearing events and blocks), version and update check |
| WebSocket hub         | Client registration, origin validation, broadcast of heartbeat, console, ban/unban, server health, and operation progress messages                                                                                   |
| SQLite storage        | `ban_events` (with the `ban_events_fts` search index), `app_settings`, `servers`, `permanent_blocks`, `operations` (background change queue), `server_snapshots` (cached dashboard state); `ban_events` is pruned daily according to the configured event retention window                                     |
| Connector manager     | One connector instance per configured server; installs the callback action on new servers                                                                                         |
| Alert dispatcher      | Pluggable providers: Email (SMTP), Webhook, Elasticsearch; per-event toggles and country-based filtering                                                                          |
| GeoIP / Whois         | IP-to-country and hostname resolution through MaxMind databases or ip-api.com; used in the UI, in alerts, and in ban insights                                                     |
| Firewall integrations | MikroTik over SSH; pfSense, OPNsense and UniFi Network over their REST APIs; all parameters validated before dispatch                                                                            |


## Network requirements


| Path                      | Protocol / port                                                  | Direction        | Authentication                     |
| ------------------------- | ---------------------------------------------------------------- | ---------------- | ---------------------------------- |
| Browser -> Fail2ban-UI             | HTTPS / WSS, port 8080 by default (place behind a reverse proxy) | inbound to Fail2ban-UI    | OIDC session (optional)            |
| Fail2ban-UI -> SSH-connected host   | SSH, port 22                                                     | outbound from Fail2ban-UI | SSH key, dedicated service account |
| Fail2ban-UI -> agent-connected host | HTTP(S), agent port                                              | outbound from Fail2ban-UI | Agent token                        |
| Fail2ban host -> Fail2ban-UI        | HTTP(S) `POST /api/ban`, `/api/unban`                            | inbound to Fail2ban-UI    | `X-Callback-Secret` header         |
| Fail2ban host -> Fail2ban-UI (tunneled) | HTTP inside the existing SSH connection (`ssh -R <tunnel port>:localhost:<server port>`) | no additional inbound port; reuses the outbound SSH session | `X-Callback-Secret` header, transport encrypted by SSH |
| Fail2ban-UI -> alert providers      | SMTP / HTTPS / Elasticsearch API                                 | outbound from Fail2ban-UI | Provider-specific                  |
| Fail2ban-UI -> edge firewall        | SSH (MikroTik) or HTTPS (pfSense, OPNsense, UniFi)                   | outbound from Fail2ban-UI | Device credentials / API token     |


**Important:** Do not expose Fail2ban-UI directly to the public Internet. Place it behind a reverse proxy, VPN, or firewall rules, and enable OIDC where possible. The callback endpoint is the only path that managed hosts must be able to reach.

## Additional resources

- [Installation](installation.md)
- [Configuration reference](configuration.md) - environment variables, callback URL and secret, OIDC
- [Reverse proxy guide](reverse-proxy.md) - production proxy examples and WebSocket requirements
- [Security guidance](security.md) - deployment posture, SELinux notes
- [Alert providers](alert-providers.md)
- [Threat intelligence](threat-intel.md)
- [API reference](api.md)
- Deployment guides: [container](../deployment/container/README.md), [systemd](../deployment/systemd/README.md)
- Remote agent: [fail2ban-ui-agent](https://github.com/swissmakers/fail2ban-ui-agent)

### OpenWrt integration (`internal/integrations/openwrt.go`)

- Registered under integration ID `openwrt` and configured via `OpenWrtIntegrationSettings` (`advancedActions.openwrt`).
- Requires `banIP` on the target router and executes POSIX-compliant SSH commands: validates `/etc/banip/banip.blocklist`, ensures a trailing newline before appending, checks that the target `nft` set exists (e.g. `blocklistv4` on OpenWrt 23.05 vs `blocklist.v4` on 24.10), and returns errors on write/nft failures.
- Shares SSH host-key pinning with other integrations via `pinnedHostKeyCallback` (`internal/integrations/ssh_hostkey.go`), with no insecure-skip fallback.
