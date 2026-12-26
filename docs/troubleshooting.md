# Troubleshooting

## UI not reachable

Check:

* The container or service is running. `curl -fsS http://127.0.0.1:8080/healthz` on the host returns `ok` while the UI process serves HTTP.
* The host firewall allows the configured port.
* The reverse proxy forwards correctly, if one is used.

## A server shows Degraded or Down

The UI probes every enabled server every 45 seconds and shows the result as a colored dot next to the server name. Open **Manage servers** to see the reason.

* **Down** means Fail2ban did not answer `fail2ban-client ping`, or the UI could not reach the host or agent. Bans still work on the host only if Fail2ban itself runs; check the service there first.
* **Degraded** means Fail2ban runs, but ban events cannot reach the UI. For SSH servers, the UI runs `curl` on the host against `/api/healthcheck/callback`: install `curl`, check the callback URL and secret, and check the reverse tunnel if one is enabled. For agents, the agent reports its callback registration and the last delivery error; the UI re-sends a missing or outdated registration automatically.
* **Unknown** appears for a few seconds after startup or after adding a server.

```bash
podman ps
podman logs fail2ban-ui

# systemd:
systemctl status fail2ban-ui
journalctl -u fail2ban-ui -f

# firewalld:
firewall-cmd --list-all
firewall-cmd --add-port=8080/tcp --permanent
firewall-cmd --reload
```

## Stays in Checking result

When the UI cannot confirm that a command took effect, for example because the connection dropped or Fail2ban did not answer after a restart, the change shows **Checking result**. The UI then blocks further changes on that server and reads the server state every few seconds until it can confirm the outcome. It never sends the command again.

The notice shows why the check is still waiting. The most common reasons:

* Fail2ban is not running on the host. Start it -> the check completes once Fail2ban answers.
* Reading the server state takes longer than 30 seconds. On SSH hosts, check how long `time sudo fail2ban-client banned` takes on the host and how long an SSH login takes.

## Local connector fails

Check:

* The `jq` package is installed on the host.
* Fail2ban is running and the socket exists.
* The container has the socket directory mounted, not the socket file itself.
* Permissions allow access to the socket.
* SELinux is not denying access.
* The configuration path contains the complete Fail2ban configuration, not only custom files.

If the log shows `configuration validation failed` with `Found no accessible config files`, Fail2ban-UI cannot see the complete configuration. Before it applies a change, Fail2ban-UI validates the configuration path with `fail2ban-client -t`. That path must contain `fail2ban.conf`, `jail.conf` and the stock `action.d` and `filter.d` files. Mount the directory that holds the configuration the daemon actually loads. For containerised Fail2ban, use an image that keeps this tree in a host directory, such as linuxserver/fail2ban. See [Container deployment](../deployment/container/README.md#all-in-one-setup-fail2ban--fail2ban-ui).

If the socket disappears from the container after Fail2ban restarts on the host, while it still exists on the host, systemd recreated the socket directory. A bind mount keeps pointing at the old, deleted directory, so the container sees it empty. This happens when `/run/fail2ban` is a systemd runtime directory, as with newer Fail2ban versions that ship a `fail2ban.socket` unit. Check the units on the host:

```bash
systemctl cat fail2ban.service fail2ban.socket 2>/dev/null | grep RuntimeDirectory
```

If `RuntimeDirectory=fail2ban` appears without `RuntimeDirectoryPreserve=yes`, keep the directory across restarts with a drop-in (`systemctl edit fail2ban.service`, and `systemctl edit fail2ban.socket` with a `[Socket]` section if that unit exists), then restart the Fail2ban-UI container once:

```ini
[Service]
RuntimeDirectoryPreserve=yes
```

```bash
# RHEL / Rocky / AlmaLinux:
rpm -qa | grep jq

systemctl status fail2ban
ls -la /var/run/fail2ban/fail2ban.sock
fail2ban-client status

# Check the socket from inside the container:
podman exec -it fail2ban-ui ls -la /var/run/fail2ban/fail2ban.sock

# SELinux denial analysis (requires the setroubleshoot package):
sealert -a /var/log/audit/audit.log
```

## SSH connector fails

Check:

* Key-based SSH works outside the UI.
* The service account exists and has the required sudo and ACL permissions.
* The ACLs allow modifications under `/etc/fail2ban`.

```bash
ssh -i ~/.ssh/<key> <user>@<host>
sudo -l -U <user>
getfacl /etc/fail2ban

# Connect manually from the Fail2ban-UI container to the remote host
# (this example uses the development/ssh_and_local dev stack):
sudo podman exec -it fail2ban-ui ssh -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null -o BatchMode=yes \
  -i /config/.ssh/id_rsa -p 2222 testuser@127.0.0.1
```

Recommended minimum sudoers for SSH connector accounts:

```bash
<user> ALL=(ALL) NOPASSWD: /usr/bin/fail2ban-client *
<user> ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart fail2ban
<user> ALL=(ALL) NOPASSWD: /usr/bin/systemctl reload fail2ban
```

**Note:** Fail2ban-UI executes the Fail2ban commands with `sudo` over SSH. The `NOPASSWD` option is therefore required.

Configuration files, including `ui-custom-action.conf`, are written as the service account itself, not through `sudo`. Each file is staged next to its target and renamed into place, so the account needs write access to the **directories** of the Fail2ban configuration tree, `action.d` included, and rewritten files become owned by that account. Grant it with an ACL rather than a new sudoers entry:

```bash
setfacl -R -m u:<user>:rwX /etc/fail2ban
setfacl -R -d -m u:<user>:rwX /etc/fail2ban
```

A file left over from an earlier root-owned install can still be unwritable for the account. Remove it and let the UI recreate it.

## Ban/unban notifications do not appear in the UI

This is one of the most common issues. The UI receives ban and unban events from Fail2ban through HTTP callbacks. If nothing appears on the dashboard or under "Recent stored events", the callback chain is broken somewhere. Work through the following steps in order.

### Step 1: Verify the action file exists and is correct

Fail2ban-UI creates a custom action file at `/etc/fail2ban/action.d/ui-custom-action.conf` on each managed host. It contains the `curl` commands that notify the UI on bans and unbans.

```bash
cat /etc/fail2ban/action.d/ui-custom-action.conf

# Expect actionban and actionunban sections with curl commands pointing
# to your callback URL, for example http://10.88.0.1:8080/api/ban
```

On containerised hosts the file lives under `/config/fail2ban/action.d/` instead. The UI writes it wherever that host keeps its Fail2ban configuration.

The UI synchronizes this file on startup, after callback settings change, when a server is saved, and when SSH jail status reveals drift. Failed writes, config validation, or reloads remain pending. The first retry runs after 45 seconds, then the interval doubles up to 15 minutes; saving the settings or accepting a changed host key retries immediately. Check the server's sync status under **Manage servers** and the operational logs; these errors do not require debug mode. A correct file on disk is not proof that Fail2ban loaded it. Check that the SSH service account may write to `action.d` and run `fail2ban-client -t` and `reload`. The preceding file content is retained in `ui-custom-action.conf.f2bui.bak`, including its callback credential; keep this backup private.

Two values are expected to differ from the global callback URL:

- Servers with **Enable reverse tunnel for events** turned on carry `http://localhost:<tunnel port><BASE_PATH>`. That is correct, see [Reverse SSH tunnel for callbacks](configuration.md#reverse-ssh-tunnel-for-callbacks). Their status also reports callback health through the tunnel, including authentication and routing failures.
- Servers running the agent have no action file at all. The agent holds its callback configuration itself and refreshes it on every poll.

If the file does not exist or looks wrong, open **Manage servers** on the dashboard and save the server again: saving re-writes the action file and reloads Fail2ban. **Test connection** only reads from the host and never changes it.

### Step 2: Verify jail.local references the action

Fail2ban-UI writes a `jail.local` that uses the custom action:

```bash
head -30 /etc/fail2ban/jail.local

# Look for lines such as:
#   action = %(action_mwlg)s
# and a definition of action_mwlg that references ui-custom-action
```

If `jail.local` was created manually or by another tool, `ui-custom-action` might not be referenced. The simplest fix is to let the UI manage `jail.local`: remove the manual version and click **Save** on the settings page, so that the UI writes its managed version.

### Step 3: Check connectivity from the Fail2ban host to the UI

The `curl` command in the action file must reach the callback URL. Test from the Fail2ban host (or from inside its container, if Fail2ban runs in one):

```bash
# Replace with your actual Fail2ban-UI address:
curl -s -o /dev/null -w "%{http_code}" http://10.88.0.1:8080/api/version

# Expected: 200
# On connection refused, timeout, or another error, fix network/firewall rules first.
```

Common causes:

* A container on bridge networking with a callback URL pointing to `127.0.0.1`. Use the host IP, or `--network=host`.
* A firewall on the UI host blocking the port.

### SELinux: callbacks blocked (`curl` denied)

If bans work but events never reach the UI, and the audit log shows SELinux denying `curl` in domain `fail2ban_t` when connecting to an HTTP or HTTPS port (for example `name_connect` to `http_port_t` on 443), the Fail2ban action cannot reach the callback URL.

On RHEL, Rocky Linux, AlmaLinux, and similar:

```bash
sudo setsebool -P nis_enabled 1
```

Then trigger a test ban and check `audit.log` or `sealert` again. This is the same remedy that `setroubleshoot` suggests for this denial pattern. If your policy team cannot use `nis_enabled`, they can craft an explicit allow rule. Do not turn SELinux off globally.

### Step 4: Verify the callback secret

Every callback must include the `X-Callback-Secret` header, and the value must match what the UI expects. The UI does not display the stored secret: the **Callback secret** field under **Settings -> General** stays masked, and **Show secret** only reports that the secret is stored on the server. If you set the secret yourself, it is in the `CALLBACK_SECRET` variable of the container or service environment.

```bash
# Secret used by the action file:
grep "X-Callback-Secret" /etc/fail2ban/action.d/ui-custom-action.conf

# Compare with CALLBACK_SECRET, or with the action file of a server whose events arrive
```

If they do not match, save the server again under **Manage servers** to re-deploy the action file, or update the secret in the action file manually and restart Fail2ban.

### Step 5: Simulate a ban notification with curl

This is the most direct way to test the full callback chain. Run it from any host that can reach the UI:

```bash
FAIL2BAN_UI_HOST="your_fail2ban_ui_host"
SECRET="your_secret"

curl -v -X POST http://$FAIL2BAN_UI_HOST:8080/api/ban \
  -H "Content-Type: application/json" \
  -H "X-Callback-Secret: $SECRET" \
  -d '{
    "serverId": "local",
    "ip": "203.0.113.42",
    "jail": "sshd",
    "hostname": "testhost",
    "failures": "5",
    "logs": "Jun 15 12:00:00 testhost sshd: Failed password for root from 203.0.113.42"
  }'
```

Expected response:

```json
{"message":"Ban notification processed successfully"}
```

If it works, you should immediately see a new entry under "Recent stored events" on the dashboard, delivered as a real-time WebSocket update without refreshing.

Common error responses:

| Response | Cause |
|----------|-------|
| `401` with `"Callback secret not configured"` | No secret set in the UI settings |
| `401` with `"Invalid callback secret"` | Secret mismatch |
| `400` with `"invalid IP"` | The IP address in the payload is malformed |
| `400` with `"Invalid request"` | JSON parsing failed; check that `ip` and `jail` are present |

To simulate an unban:

```bash
curl -v -X POST http://$FAIL2BAN_UI_HOST:8080/api/unban \
  -H "Content-Type: application/json" \
  -H "X-Callback-Secret: $SECRET" \
  -d '{
    "serverId": "local",
    "ip": "203.0.113.42",
    "jail": "sshd",
    "hostname": "testhost"
  }'
```

### Step 6: Check what Fail2ban is actually sending

If the curl test works but real bans still do not show up, Fail2ban itself might not execute the action correctly:

```bash
# Trigger a real ban (use a test jail or a test IP):
fail2ban-client set sshd banip 198.51.100.1

# Watch the Fail2ban log for errors:
tail -f /var/log/fail2ban.log

# Look for lines like:
#   ERROR   ... Action ... failed
#   WARNING ... Command ... failed
```

The callback runs detached from Fail2ban, so a slow or unreachable UI never delays the next ban. As a consequence, Fail2ban does not log a failed **delivery**: a missing `jq` or a TLS error only shows up when you run the command manually, as described next.

You can also run the exact `curl` command from the action file manually. Extract it, substitute the Fail2ban variables (`<ip>`, `<name>`, and so on) with real values, and drop the surrounding `( ... ) </dev/null >/dev/null 2>&1 &` so that errors are printed:

```bash
grep -A5 "actionban" /etc/fail2ban/action.d/ui-custom-action.conf
```

Running it in a shell reveals whether `jq` is missing, `curl` has TLS issues, and similar problems. Common causes at this stage:

* **`jq` not installed.** The action file uses `jq` to build the JSON. Install it: `dnf install jq` or `apt install jq`.
* **TLS certificate issues.** Configure a trusted certificate chain. `CALLBACK_INSECURE_TLS=true` explicitly enables `-k` for HTTPS callbacks when certificate verification must be disabled.
* **Fail2ban has not loaded the change.** The UI validates configuration and reloads Fail2ban after synchronizing it. Check for a pending sync or reload error before attempting a manual reload.

### Step 7: Check the Fail2ban-UI logs

The UI logs every incoming callback:

```bash
# Container:
podman logs -f fail2ban-ui

# systemd:
journalctl -u fail2ban-ui -f

# Look for lines like:
#   Parsed ban request - IP: ..., Jail: ...
#   Invalid callback secret ...
#   JSON parsing error ...
```

With **Debug log** turned on under **Settings -> General**, the raw JSON body of every incoming callback is logged as well.

Configured secrets and callback authentication headers are redacted from application and browser console logs. The browser console stream is restricted to administrators. Debug mode is not required for SSH connection, tunnel health, or config sync failures. Callback retries are bounded; they cannot recover events after a prolonged outage because there is no persistent outbound queue.

### Step 8: Verify that the serverId resolves

The callback payload includes a `serverId`, which the UI uses to match the event to a configured server. If the `serverId` matches no known server, or the server is disabled, the callback is rejected. A callback without `serverId` is matched by the reported hostname and falls back to the default server.

Check that the `serverId` in the action file matches the **Server-ID** of the server. To see it, open **Manage servers** and click **Edit** on the server, or query the API:

```bash
curl -s http://$FAIL2BAN_UI_HOST:8080/api/servers \
  -H "X-F2B-Server: default" | jq '.servers[] | {id, name, hostname}'
```

### Quick reference: end-to-end callback flow

```
Fail2ban detects an intrusion
  -> triggers actionban in ui-custom-action.conf
    -> curl POST /api/ban with JSON payload + X-Callback-Secret header
      -> Fail2ban-UI validates the secret
        -> validates the IP format
          -> resolves the server (by serverId)
            -> stores the event in SQLite (ban_events)
              -> broadcasts over WebSocket to all connected browsers
                -> optional: dispatches an alert (Email / Webhook / Elasticsearch)
                  -> optional: evaluates advanced actions (recurring offenders)
```

If any step fails, the chain stops and the event does not appear in the UI.

### Restored bans after a Fail2ban service restart

The generated action file `/etc/fail2ban/action.d/ui-custom-action.conf` sets:

```ini
norestored = 1
```

With `norestored = 1`, Fail2ban skips `actionban` and `actionunban` for ban events that are marked as *restored*. Why this is set, and what it means:

* After a Fail2ban service restart, previously active blocks are loaded back from the persistence storage. Those bans are treated as restored, not as fresh bans in the current process. This is intended behavior - re-running the actions would flood the UI and any connected log-management system with duplicate events.
* As a consequence, if you unban one of those restored IPs, Fail2ban does *not* execute `actionunban`. Fail2ban-UI never receives the `POST /api/unban`, so no unban toast and no new row under "Recent stored events" appears.
* Bans created *after* the last restart, and unbanned *without* another restart in between, go through the normal action pipeline. For those, ban and unban callbacks behave as expected.

The symptom "unban works, but the UI only records unbans for *new* blocks" therefore matches `norestored = 1` combined with a Fail2ban restart between the original ban and the unban.

### The Logs button stays grey

The **Logs** button shows the log lines that the ban action sent with the event. The action collects them on the Fail2ban host at the moment of the ban. It searches the jail's `logpath` for the banned IP, newest lines first and up to `grepmax` lines (default 200). If that finds nothing, it searches the systemd journal of the last day. Fail2ban-UI does not read log files for this, so mounting logs into the Fail2ban-UI container does not change it.

The button stays grey when an event arrived without log lines, for example:

* The jail calls `ui-custom-action` directly without a `logpath`. The action then searches `/dev/null`. Use `action = %(action_mwlg)s`, which passes the jail's log path, or pass it yourself: `ui-custom-action[logpath="%(logpath)s"]`.
* The jail reads the systemd journal (`backend = systemd`), but the Fail2ban host or container has no `journalctl` or no access to the journal.

Events that were stored without log lines keep a grey button. A fix applies to new bans.

## Alert provider issues

### Alerts not sent (any provider)

1. Verify that **Alerts for bans** or **Alerts for unbans** is on under **Settings -> Alerts**. New installations start with alerts disabled.
2. Check which alert provider is selected, and re-check all settings of the active provider. The email provider needs a destination address, an SMTP host, and a sender address; without them the UI skips email alerts and logs a warning.
3. Check the country filter: if specific countries are selected, only IPs geolocated to those countries trigger alerts. Set it to `ALL` to alert on every event.
4. Confirm the dispatch in the Fail2ban-UI logs (enable debug logging for more detail):

```bash
podman logs -f fail2ban-ui

# Successful email alert:
#   sendEmail: Successfully sent email to ...
# Successful webhook:
#   Webhook alert sent: POST https://example.com/hook -> 200
# Successful Elasticsearch:
#   Elasticsearch alert indexed: https://es.example.com:9200/logs-fail2ban_ui.events-default/_doc?require_data_stream=true -> 201
```

### Email: test email works, but ban alerts do not arrive

This typically happens because a real ban alert looks different from a test email - it contains IPs, special characters, and possibly attack payloads, which can trigger spam filtering. Check:

* The Fail2ban-UI logs show "Successfully sent email" for the ban event. If so, the problem is not on the Fail2ban-UI side.
* The email may be landing in spam. Check the spam or junk folder.
* Some SMTP servers, especially Office365, are strict about message formatting. Fail2ban-UI uses `\r\n` line endings and includes `Message-ID` and `Date` headers for compliance, but strict policies may still require a whitelist entry in the company's spam policy. Make sure you run the latest version.

### Webhook: HTTP 400 or connection errors

Common causes:

* **ntfy returns 400 "topic invalid".** ntfy requires the topic in the URL path, for example `https://ntfy.sh/fail2ban-alerts`, not just the base URL. With JSON payloads, the topic must be either in the URL path or in the JSON body as a `topic` field.
* **Connection refused.** The webhook URL is not reachable from the Fail2ban-UI host. Test with curl from the same host or container.
* **401/403.** The endpoint requires authentication. Add the appropriate header in the **Custom headers** field, for example `Authorization: Bearer <token>`.
* **TLS certificate errors.** For self-signed endpoints, enable **Skip TLS certificate verification**.

Manual test:

```bash
curl -v -X POST https://your-webhook-url \
  -H "Content-Type: application/json" \
  -d '{"event":"test","ip":"203.0.113.1","jail":"sshd","hostname":"testhost","country":"US","failures":"3","timestamp":"2026-02-23T00:00:00Z"}'
```

### Elasticsearch: connection or indexing failures

Common causes:

* **Connection refused / timeout.** Verify that the Elasticsearch URL is reachable from the Fail2ban-UI host.
* **401 Unauthorized.** API key or credentials are incorrect. Verify the key in Kibana under **Stack Management -> API Keys**.
* **Denied writing (403).** The API key lacks the `create_doc` and `auto_configure` privileges on the data stream. Keys created for the old `fail2ban-events-*` indices can't write to `logs-fail2ban_ui.events-*`; create a new key as described in [alert-providers.md](alert-providers.md#2-create-an-api-key).
* **Not a data stream (404).** The configured name is a plain index, or no index template with data streams enabled matches it. Use the default `logs-fail2ban_ui.events-default`, or create a data stream template for your name.
* **Unrecognized parameter `require_data_stream` (400).** Elasticsearch is older than 8.13. Upgrade the cluster.
* **Unexpected field types.** Without the Fail2ban-UI index template, the built-in `logs-*-*` template maps fields dynamically. Create the template as described in [alert-providers.md](alert-providers.md#elasticsearch-setup); it applies to backing indices created afterwards, so roll the data stream over with `POST logs-fail2ban_ui.events-default/_rollover`.

Manual test:

```bash
curl -v -X POST "https://your-es-url/logs-fail2ban_ui.events-default/_doc?require_data_stream=true" \
  -H "Content-Type: application/json" \
  -H "Authorization: ApiKey YOUR_BASE64_KEY" \
  -d '{"@timestamp":"2026-02-23T00:00:00Z","event.kind":"alert","event.type":"test","source.ip":"203.0.113.1"}'
```

### Switching providers

When switching alert providers, for example from Email to Webhook:

1. The previous provider's settings are preserved in the database; switching back restores them.
2. Save the settings after changing the provider.
3. Always use the test button for the new provider before relying on it for real events.

## Bans fail due to the firewall backend (nftables / firewalld)

Symptoms often mention `iptables (nf_tables)` or action startup errors. Use a banaction that matches the host's firewall backend:

| Backend | Banaction | Banaction allports |
|---------|-----------|--------------------|
| firewalld (RHEL, Rocky Linux, AlmaLinux) | `firewallcmd-rich-rules` | `firewallcmd-allports` |
| nftables | `nftables-multiport` | `nftables-allports` |
| legacy iptables | `iptables-multiport` | `iptables-allports` |

## Banned IPs pass the firewall after a jail stops (nftables)

All nftables jails share one table, `inet f2b-table`. When a jail stops, the `nftables` action of Fail2ban 1.1.0 runs `grep -P` to check whether other jails still have sets in that table. Busybox `grep` in Alpine based containers, such as `linuxserver/fail2ban` and the agent image, has no `-P`, and SELinux denies it to Fail2ban on RHEL. The check fails, and the action deletes the whole table with the sets of all other jails. Fail2ban still lists the bans, but the firewall no longer blocks them. A jail stops when you disable or delete it, and when the UI restarts a single jail after a ban action change.

Fail2ban-UI prevents this with `action.d/nftables.local`, which replaces the two commands with the fixed versions from Fail2ban 1.1.1. The UI writes it together with `ui-custom-action.conf`, and the agent before each reload or restart. The file is removed again once `nftables.conf` no longer uses `grep -P`. If you maintain your own `nftables.local`, the UI leaves it alone and logs a warning; copy the two commands into your file.

To check a host, compare the bans of a jail with its firewall set:

```bash
fail2ban-client get <jail> banip
nft list set inet f2b-table addr-set-<jail>
```

If the set is missing or holds fewer addresses, restart Fail2ban. It restores the bans from its database.

## OIDC login problems

Check:

* The issuer URL is correct and reachable.
* The redirect URI matches exactly: `https://<host>/auth/callback` (including any `BASE_PATH`).
* The provider client configuration includes the post-logout redirect `https://<host>/auth/login`.

```bash
podman logs fail2ban-ui
# For more detail, turn on "Debug log" under Settings > General.
```

## WebSocket not connecting

If real-time dashboard updates - ban and unban events appearing without a page refresh - do not work, check:

* The browser console for WebSocket errors (F12 -> Console).
* The WebSocket status indicator in the UI header.
* The reverse proxy, if one is used, supports WebSocket upgrades.

Common causes:

* **Reverse proxy not forwarding WebSocket.** Nginx requires an explicit upgrade configuration:

  ```nginx
  location /api/ws {
      proxy_pass http://127.0.0.1:8080;
      proxy_http_version 1.1;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection "upgrade";
      proxy_set_header Host $host;
      proxy_set_header X-Real-IP $remote_addr;
  }
  ```

* **Origin mismatch.** The WebSocket endpoint validates that the `Origin` header matches the `Host` header. If the reverse proxy rewrites `Host` but not `Origin`, the connection is rejected. Keep both headers consistent.
* **OIDC session expired.** With OIDC enabled, the WebSocket requires a valid session. After expiry, the connection fails with a 302 redirect or a 401 error. Log in to the UI again.

## Database issues

Check:

* `/config` is writable by the container or service user.
* The SQLite file permissions are correct.

```bash
ls -la /opt/fail2ban-ui
sqlite3 /opt/fail2ban-ui/fail2ban-ui.db "PRAGMA integrity_check;"
```

Expected output: `ok`. Any other output indicates a problem - investigate filesystem errors and restore from backup if needed.

### Database growing large

The `ban_events` table dominates the file size. Check the configured retention window under **Settings -> Data and enrichment -> Event retention (days)** - the default is 180, and `0` disables pruning entirely. Pruning runs at startup and then every 24 hours; look for `Pruned N ban events older than D days` in the log.

Reducing the window does not shrink the file on its own. To reclaim the space, stop the service and run:

```bash
sqlite3 /opt/fail2ban-ui/fail2ban-ui.db "VACUUM;"
```

See [configuration.md](configuration.md#event-retention).

### Event searches return nothing or are slow

The event list uses an SQLite FTS5 index, which is rebuilt automatically when it falls out of sync with `ban_events`. If SQLite was built without FTS5, the UI silently falls back to `LIKE` matching, which is noticeably slower on large tables. Search result counts are capped at 5000, so a total of `5001` means "more than 5000 matches" rather than an exact count.

## Reverse proxy checks

If the UI loads but real-time updates fail:

* Verify the proxy forwards WebSocket upgrades to `/api/ws`.
* Ensure the proxy preserves `Host` and does not create an `Origin`/`Host` mismatch.
* Confirm TLS termination and the backend route target are correct.

Reference configurations: [reverse-proxy.md](reverse-proxy.md).

## pfSense (Netgate Nexus) integration

The **pfSense (Netgate Nexus)** integration talks to the official Netgate Nexus API (pfSense Plus 25.07+, enabled under *System > Advanced > Netgate Nexus*). Unlike the legacy pfSense REST API package, Nexus has no static API tokens: Fail2ban-UI authenticates with a pfSense user account and caches the short-lived JWT session token it receives from `POST /login`.

### Nexus login fails (401 / "Nexus login failed")

* Verify Base URL and port: the Nexus GUI/API listens on **8443 (HTTPS)** or **8080 (HTTP)** as shown under *System > Advanced > Netgate Nexus*.
* Verify the username/password against a direct GUI login at the same URL (e.g. `https://<firewall>:8443/login`).
* With self-signed certificates tick **Skip TLS verification (self-signed)**.
* Make sure the Netgate Nexus controller is actually enabled for the instance and reachable from the Fail2ban-UI host (the firewall must allow the API port from the UI's network).

### Nexus login works but blocks fail with permission errors

The configured user must belong to a User Manager group whose API authorization grants the **modify** capability for firewall aliases (for example a group with the `mim_firewall` role or equivalent per-interface modify permissions). Read-only users can list aliases but cannot create or update them.

### Alias updates are refused with "truncated"

Nexus caps the number of values returned per alias (`maxvalues`). Fail2ban-UI requests a high limit, but if the firewall still reports the alias as truncated it refuses to rewrite it to avoid dropping entries. Clean up the alias (or lower its size below the firewall's `maxvalues` cap) and retry.

### Alias creation fails with "name must only contain alpha-numeric and underscore characters"

The Netgate Nexus API is stricter than the pfSense REST API package: alias names may only contain alpha-numeric characters and underscores (no hyphens, no dots). Fail2ban-UI validates this in the settings form, but double-check the configured alias if the setting predates it.

### Blocks apply but traffic is not filtered

Fail2ban-UI triggers a filter reload after every alias change; if it logs a warning about the reload, apply the firewall filter manually once (Status > Filter Reload) and check the alias under *Firewall > Aliases* shows the expected IPs.
