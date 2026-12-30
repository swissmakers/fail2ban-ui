# Fail2ban-UI

**Enterprise-Grade Intrusion Detection System Management Platform**

[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Release](https://img.shields.io/github/v/release/swissmakers/fail2ban-ui?label=Release)](https://github.com/swissmakers/fail2ban-ui/releases)
[![Docker pulls](https://img.shields.io/docker/pulls/swissmakers/fail2ban-ui?label=Docker%20pulls&logo=docker&logoColor=white)](https://hub.docker.com/r/swissmakers/fail2ban-ui)
[![Go version](https://img.shields.io/github/go-mod/go-version/swissmakers/fail2ban-ui?logo=go)](go.mod)
[![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey)](https://www.linux.org/)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-db61a2?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/swissmakers)

> Maintained in our free time and free forever. If it is useful to you,
> [feel free to sponsor the project](https://github.com/sponsors/swissmakers).

Fail2ban-UI is a management platform for operating Fail2ban across one or more Linux hosts. It provides a central place to review bans, search and unban IP addresses, manage jails and filters, and receive notifications.

The project is maintained by Swissmakers GmbH and released under AGPL-3.0.

[Quick start](#quick-start-container) - [Documentation](#documentation) - [Configuration reference](docs/configuration.md) - [Architecture](docs/architecture.md) - [Screenshots](#screenshots)

[![Dashboard](screenshots/0_Dashboard.png)](screenshots/0_Dashboard.png)

## What this project does

If you run Fail2ban on more than a few servers, you know the problem: a customer or member is locked out and you log in to one host after the other to find the jail that banned the address.

Fail2ban-UI does not replace Fail2ban. Ban decisions are still made by the Fail2ban daemon on each host, also when the UI is down. The UI connects to existing instances and adds:

* A dashboard of active jails and recent ban/unban activity, updated in real time over WebSocket
* Centralized search, ban, and unban operations across all jails and servers
* A server manager for local, SSH-connected and agent-connected Fail2ban instances
* Remote jail and filter configuration management
* Background changes with progress, per-server queues and automatic config-recovery for bad configs
* Filter debugging with live log-pattern testing
* Ban insights with a Kibana-like ban/unban timeline, incident comparison to isolate repeat attackers and country-level analytics
* Recurring-offender handling with permanent blocks on MikroTik, pfSense, OPNsense, and UniFi Network
* Persistent event history and permanent-block records, with data management built in
* Configurable alerts over Email (SMTP), Webhook, and Elasticsearch, with GeoIP/Whois enrichment and country filtering
* Optional OIDC login (Keycloak, Authentik, Pocket-ID, or any other standard OIDC provider) with an admin and a support role
* Least-privilege, SELinux-aware deployment patterns

## How it works

The UI runs as a single Go binary, in a container or as a systemd service. Two independent data paths connect it to the managed hosts:

* **Control path** (blue) -> Fail2ban-UI manages each Fail2ban instance through one of three connectors (see below): reading jail status, banning and unbanning, editing configuration, restarting the service.
* **Event path** (green) -> every ban and unban event is posted back to the UI over HTTP(S), authenticated by a shared callback secret. On local and SSH hosts, a custom Fail2ban action (`ui-custom-action`) sends it, on agent hosts the agent itself. The UI stores the event, broadcasts it to connected browsers, and triggers alerts and advanced actions.

[![Architecture-Diagram](docs/diagrams/architecture.drawio.svg)](docs/diagrams/architecture.drawio.svg)

See [docs/architecture.md](docs/architecture.md) for the data-flow description.

## Connector types

| Connector | Typical use | Notes |
|-----------|-------------|-------|
| Local | Fail2ban runs on the same host as the UI | Uses the Fail2ban Unix socket and local files |
| SSH | Manage remote hosts without installing an agent | Key-based SSH with a dedicated service account and minimal sudo rules. An optional reverse SSH tunnel brings the ban events back from hosts that cannot reach the UI (NAT, isolated DMZ) |
| Agent | Environments where SSH from the UI host is not desired | [fail2ban-ui-agent](https://github.com/swissmakers/fail2ban-ui-agent) runs on the Fail2ban host, also available as [container image](https://hub.docker.com/r/swissmakers/fail2ban-ui-agent) |

## Quick start (container)

### Prerequisites

* A Linux host with Podman or Docker
* For a local Fail2ban instance: the complete Fail2ban configuration directory (including `fail2ban.conf` and `jail.conf`) and the directory that holds the Fail2ban socket, both mounted into the container. Fail2ban-UI validates the complete configuration before it applies a change.
* On every host managed through the local or SSH connector: `curl` and `jq`. The ban action uses them to report events to the UI. SSH hosts also need `python3`.

### Procedure

Run the container with the local connector:

```bash
podman run -d --name fail2ban-ui --network=host \
  -v /opt/fail2ban-ui:/config:Z \
  -v /etc/fail2ban:/etc/fail2ban:Z \
  -v /var/run/fail2ban:/var/run/fail2ban \
  -v /var/log:/var/log:ro \
  swissmakers/fail2ban-ui:latest
```

### Verification

1. Open `http://localhost:8080`.
2. On the dashboard, click **Manage servers**.
3. Click the local server, then **Enable** and **Test connection**.

For Compose, systemd, SELinux, and the remote connectors, see the documentation below.

## Documentation

* [Installation](docs/installation.md)
* [Configuration reference](docs/configuration.md) - environment variables, callback URL and secret, OIDC
* [Architecture overview](docs/architecture.md)
* [Reverse proxy guide](docs/reverse-proxy.md)
* [Security guidance](docs/security.md) - recommended deployment posture
* [Alert providers](docs/alert-providers.md) - Email, Webhook, Elasticsearch
* [Threat intelligence](docs/threat-intel.md) - AlienVault OTX, AbuseIPDB
* [Webhook integration guide](docs/webhooks.md)
* [API reference](docs/api.md)
* [Troubleshooting](docs/troubleshooting.md)

Deployment guides in this repository:

* Container: [deployment/container/README.md](deployment/container/README.md)
* systemd: [deployment/systemd/README.md](deployment/systemd/README.md)
* Optional container SELinux modules (socket/log access): [deployment/container/SELinux/](deployment/container/SELinux/) - host-side Fail2ban `curl` callbacks often need the `nis_enabled` boolean instead; see [docs/security.md](docs/security.md#selinux)

Development and testing stacks:

* OIDC dev stack: [development/oidc/README.md](development/oidc/README.md)
* SSH and local connector dev stack: [development/ssh_and_local/README.md](development/ssh_and_local/README.md)

## Security notes

Think before exposing the UI:

* Do not expose your Fail2ban-UI directly to the public Internet. Place it behind a reverse proxy, VPN, or firewall rules, and enable OIDC where possible.
* The SSH connector should use a dedicated service account with minimal sudo permissions and ACLs - at minimum `sudo fail2ban-client *` and `sudo systemctl restart fail2ban`.
* All IP addresses are validated with strict IPv4/IPv6/CIDR parsing before they reach any integration or command, which prevents command injection.
* WebSocket connections are protected by same-origin validation and require authentication when OIDC is enabled.
* The default GeoIP provider sends banned IP addresses to ip-api.com. To keep the lookups on your host, use a local MaxMind database.

See [docs/security.md](docs/security.md) for details. Found a security problem? Please report it privately as described in [SECURITY.md](SECURITY.md).

## Screenshots

All views are shown in [screenshots/README.md](screenshots/README.md).

### Ban insights

[![Ban insights](screenshots/2.3_Dashboard_Log_Overview_BanInsights.png)](screenshots/2.3_Dashboard_Log_Overview_BanInsights.png)

Ban insights brings SIEM-like analysis to environments without a full SIEM. The ban and unban activity timeline works like the one in Kibana: drag to zoom into a time range, use presets from 8 hours to 30 days, or define a custom range of up to 12 months.

Typical workflows:

* **Correlate two incidents.** Pin one spike as Incident A and another as Incident B -> for example, last week's attack and this week's. The incident compare lists the IPs present in both. Addresses that return across incidents are repeat attackers rather than false positives, and can be blocked permanently on the configured firewall integration with one click.
* **Block a botnet in one click.** Select a time range in which no legitimate user is normally active, such as a nightly spike, and permanently block every IP in it on the configured firewall integration (MikroTik, pfSense, OPNsense, UniFi).

### Edit jail configuration

[![Edit jail](screenshots/1.2_Dashboard_Manage_Jails_Edit.png)](screenshots/1.2_Dashboard_Manage_Jails_Edit.png)

Clicking **Edit** next to a jail opens the configuration editor. Edit the jail and filter settings, add or change log paths and test them, then save -> the change is pushed to the managed host and Fail2ban is reloaded.

### Filter debug

[![Filter test results](screenshots/3.1_Filter_Debug_Testresult.png)](screenshots/3.1_Filter_Debug_Testresult.png)

Test Fail2ban filter regex patterns against log lines before you deploy them. The result shows which log lines match the filter pattern. Turn on **Show IP and time of every match** to see what Fail2ban reads from each line.

## Contributing

Documentation and deployment guidance in security tooling is never "done", and engineers are not always the fastest at writing it down in docs.

If you see a clearer way to describe installation steps, safer container defaults, better reverse-proxy examples, SELinux improvements, or a more practical demo environment, please contribute. Small improvements (typos, wording, examples) are just as valuable as code changes.

See [CONTRIBUTING.md](CONTRIBUTING.md) for details, also for adding a new UI language.

## Sponsor this project

[![GitHub Sponsors](https://img.shields.io/github/sponsors/swissmakers?label=Sponsors&logo=github)](https://github.com/sponsors/swissmakers)

Fail2ban-UI is built and maintained by a small team at Swissmakers GmbH, in our free
time. Nobody is paid for it, there is no paid edition, and no feature is locked behind a licence key.

If the project saves you time, or if your infrastructure depends on it, consider [sponsoring it](https://github.com/sponsors/swissmakers). Sponsorship pays for build and
release infrastructure, image hosting, the firewall test lab (MikroTik, pfSense, OPNsense) and all the rest of our work.

Company sponsors are listed with their logo in this README and on [fail2ban-ui.com](https://fail2ban-ui.com). See [SPONSORS.md](SPONSORS.md).

Not in a position to sponsor? Reporting a reproducible bug, improving the docs or [translating the UI](CONTRIBUTING.md) helps just as much.

## License

AGPL-3.0. See [LICENSE](LICENSE).

## OpenWrt integration

- **OpenWrt (`openwrt`)**: Requires `banIP` installed on OpenWrt. Pushes permanent bans and unbans over SSH, updating `/etc/banip/banip.blocklist` and `inet banIP` nftables sets (set names differ by release: e.g. `blocklistv4` on OpenWrt 23.05 vs `blocklist.v4` on 24.10). Requires SSH host-key verification (SHA256 fingerprint or authorized public key) and key or password auth.
