# Fail2ban-UI screenshots

This directory contains screenshots of every view of Fail2ban-UI.

## Main dashboard
![Dashboard](0_Dashboard.png)
**Description:** Overview of all active jails, banned IPs, and real-time statistics, total bans, recent activity, and quick access to the main features. **Server** switches between the managed Fail2ban instances, and **Ban an IP** bans an address in a jail by hand.

### Dark mode
![Dashboard in dark mode](0.2_Dashboard_Darkmode.png)
**Description:** The same dashboard in dark mode. Under **Settings**, **Appearance** switches between **System**, **Light**, and **Dark**. The choice is saved per browser.

### Unban IP
![Unban IP](0.1_Dashboard_unban_IP.png)
**Description:** Unban an IP address directly from the dashboard. **Show 8 more** expands the list of a jail, and **Unban** opens a confirmation dialog that names the IP address and the jail before the unban runs.

### Search
![Search](1.6_Dashboard_search.png)
**Description:** Search for an IP address, or a part of it, across all active jails of the selected server. The result lists each jail that currently bans the address, so it can be unbanned in the right place.

## Server management
![Manage servers](1_Dashboard_Manage_Servers.png)
**Description:** Add and manage multiple Fail2ban instances over local, SSH, and API agent connections. The list on the left shows the health state of each server. Select a server to see the time of the last check and when the configuration was last applied, to test the connection, or to edit it. **Test connection** only reads from the host and never changes it.

## Jail management
![Manage jails](1.1_Dashboard_Manage_Jails.png)
**Description:** **Manage jails** lists all configured jails of the selected server. The toggle next to a jail enables or disables it.

### Edit jail configuration
![Edit jail](1.2_Dashboard_Manage_Jails_Edit.png)
**Description:** Clicking **Edit** opens the configuration editor. Edit the jail and filter settings, add or change log paths and test them, then save -> the change is pushed to the managed host and Fail2ban is reloaded.

### Logpath test
![Logpath test](1.3_Dashboard_Manage_Jails_Edit_Logpathtest.png)
**Description:** **Test logpath** resolves the configured paths, including wildcards and Fail2ban variables, and reports one of three results per path: found (green, with the matched files), not found (red), or cannot verify (yellow). The yellow state means the connector's SSH user cannot read the log directory. It is a warning, not a failure: Fail2ban runs as root on the managed host and can still read the path.

### Create filter
![Create filter](1.4_Dashboard_Manage_Jails_Create_Filter.png)
**Description:** **New filter** opens the modal for creating new Fail2ban filter files, with an editor for the filter configuration.

### Create jail
![Create jail](1.5_Dashboard_Manage_Jails_Create_Jail.png)
**Description:** **New jail** opens the jail creation modal. Select a filter, and the jail configuration is pre-filled. The log path is a placeholder that you replace with the log file of your service, because a wrong path stops the jail from starting.

## Event history
![Event history](2_Dashboard_Log_Overview.png)
**Description:** The stored ban and unban events of all servers, with search, server and country filters, and a label per event that shows its state: banned, unbanned, or recurring. **Whois** and **Logs** show the details of an event, and **Ban insights** opens the analysis below.

### Whois information
![Whois](2.1_Dashboard_Log_Overview_Whois.png)
**Description:** Whois lookup modal displaying detailed information about banned IP addresses, including geographic location, ISP details, and network information.

### Ban logs
![Ban logs](2.2_Dashboard_Log_Overview_BanLogs.png)
**Description:** The log lines that triggered the ban. Web requests with an error status or a known attack pattern are highlighted in yellow.

### Ban insights
![Ban insights](2.3_Dashboard_Log_Overview_BanInsights.png)
**Description:** SIEM-like analysis without a full SIEM -> a ban/unban timeline (drag to zoom, presets from 8 hours to 30 days, custom range up to 12 months) makes spikes and attack patterns visible. Pin two spikes as Incident A and B to list the IPs present in both -> repeat attackers, not false positives. Block them permanently on the configured firewall integration with **Block all via firewall**, or select a time range where no legitimate user is active and block every IP in it with one click.

### Ban insights: countries and threat map
![Ban insights threat map](2.5_Dashboard_Log_Overview_BanInsights_ThreatMap.png)
**Description:** The lower part of Ban insights: **Bans by country**, **Bans by server**, the **Recurring IPs** with their total number, and the **Global threat map**, an interactive 3D globe.

### Threat intelligence
![Threat intelligence](2.4_Dashboard_Threat_Intel.png)
**Description:** Click an IP address to query the configured threat-intelligence provider (AlienVault OTX or AbuseIPDB) for its reputation. See [docs/threat-intel.md](../docs/threat-intel.md).

## Filter debug
![Filter debug](3_Filter_Debug.png)
**Description:** Test Fail2ban filter regex patterns against log lines before you deploy them. Turn on **Show IP and time of every match** to see which address each pattern found, and when.

### Filter test results
![Filter test results](3.1_Filter_Debug_Testresult.png)
**Description:** The result shows which log lines match the filter pattern, and which lines were ignored or missed. With **Show IP and time of every match** on, **Matched IPs** lists each address with its number of matches, and every match that counts as a failure is highlighted in yellow. Patterns without a hit are hidden, and **Show all** brings them back.

## Settings
![Settings](4_Settings.png)
**Description:** The settings page with the sections **General**, **Fail2ban defaults**, **Alerts**, **Data and enrichment**, and **Permanent blocks**. Each setting is one row, and options that depend on another setting appear only when that setting is on. The section bar stays visible while you scroll, so **Save** is always one click away.

### Debug console
![Debug console](4.1_Settings_DebugConsole.png)
**Description:** When **Console output** is on, the debug console streams the live application log into the browser -> useful for troubleshooting without querying the container logs manually. Leave it disabled in normal operation.

### Fail2ban defaults
![Fail2ban defaults](4.4_Settings_GlobalSettings.png)
**Description:** Defaults written to the `[DEFAULT]` section of the managed `jail.local` on every server. Each row shows the `jail.local` key next to the label. **Ban timing** holds `bantime`, `findtime`, and `maxretry`. While **Escalate repeat offenders** is on, the escalation can be tuned with `bantime.maxtime` (cap for escalating bans), `bantime.factor` (escalation multiplier), `bantime.rndtime`, and `bantime.overalljails` (count repeat offenses across all jails). **Jails and firewall** holds **Enable jails by default**, the `banaction` backend (nftables, firewalld, iptables), and the firewall chain. **Exceptions** holds the `ignoreip` list of addresses that are never banned.

### Alerts
![Alerts](4.3_Settings_AlertSettings.png)
**Description:** Per-event toggles for bans and unbans, country-based filtering, the maximum number of log lines per event, and the alert provider (Email (SMTP), Webhook, or Elasticsearch) with its connection settings. **Send test email** verifies the SMTP settings. The [example alert email](Example_block_email.pdf) shows what a ban alert looks like. See [docs/alert-providers.md](../docs/alert-providers.md).

### Data and enrichment
![Data and enrichment](4.5_Settings_DataEnrichment.png)
**Description:** The GeoIP and threat intelligence providers, and the event retention window.

### Permanent blocks
![Permanent blocks](4.2_Settings_AdvancedBanActions.png)
**Description:** Permanent blocking, firewall integrations (MikroTik, pfSense, OPNsense, UniFi), and recurring-offender thresholds. **Blocked IPs** lists every address that was blocked on the firewall, and **Unblock** removes it there again.

### UniFi Network integration
![UniFi integration](4.2.1_Settings_AdvancedBanActions_UniFi.png)
**Description:** The UniFi Network integration adds recurring offenders to a traffic matching list on the UniFi gateway.
