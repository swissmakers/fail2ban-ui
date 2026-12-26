# Container deployment

This guide covers building and running Fail2ban-UI with Podman or Docker.

## Quick start

### Pull the image

The image is published to three registries. Use whichever your environment prefers:

```bash
# Docker Hub (default)
podman pull swissmakers/fail2ban-ui:latest

# GitHub Container Registry
podman pull ghcr.io/swissmakers/fail2ban-ui:latest

# Swissmakers registry (fallback)
podman pull registry.swissmakers.ch/infra/fail2ban-ui:latest
```

Replace `podman` with `docker` if you use Docker.

All three receive the same multi-arch manifest (`linux/amd64` and `linux/arm64`) from the same CI build, and each push is tagged three ways: `latest`, the release version (for example `v1.6.2`), and the build commit SHA. Pin to a version tag for reproducible deployments. The images carry OCI metadata labels (`org.opencontainers.image.version`, `.revision`, `.created`, `.source`, `.licenses`), so `podman inspect` or `docker inspect` tells you exactly which build you are running.

### Run the container

```bash
podman run -d \
  --name fail2ban-ui \
  --network=host \
  -v /opt/podman-fail2ban-ui:/config:Z \
  -v /etc/fail2ban:/etc/fail2ban:Z \
  -v /var/log:/var/log:ro \
  -v /var/run/fail2ban:/var/run/fail2ban \
  swissmakers/fail2ban-ui:latest
```

The web interface is available at `http://localhost:8080`, or at your configured port.

## Building the image

### Prerequisites

- Docker or Podman
- Git

### Procedure

1. Clone the repository:
  ```bash
   git clone https://github.com/swissmakers/fail2ban-ui.git
   cd fail2ban-ui
  ```
2. Build the image:
  ```bash
   podman build -t fail2ban-ui:dev .
   # or
   docker build -t fail2ban-ui:dev .
  ```
   **Note:** The Dockerfile uses a multi-stage build with two stages, `builder` compiles the Go binary, `standalone-ui` is the final runtime image.
3. Verify the build:
  ```bash
   podman images fail2ban-ui
  ```

Build options:

```bash
# Build with a specific tag
podman build -t fail2ban-ui:v1.0.0 .

# Build without cache
podman build --no-cache -t fail2ban-ui:dev .
```

The image is the usable under the name: "`localhost/fail2ban-ui:dev`"

## Running the container

### Basic run command (local Fail2ban instance)

```bash
podman run -d \
  --name fail2ban-ui \
  --network=host \
  -v /opt/podman-fail2ban-ui:/config:Z \
  -v /etc/fail2ban:/etc/fail2ban:Z \
  -v /var/log:/var/log:ro \
  -v /var/run/fail2ban:/var/run/fail2ban \
  fail2ban-ui:latest
```

### Custom port

Change the default port (8080) with the `PORT` environment variable:

```bash
podman run -d \
  --name fail2ban-ui \
  --network=host \
  -e PORT=8436 \
  -v /opt/podman-fail2ban-ui:/config:Z \
  -v /etc/fail2ban:/etc/fail2ban:Z \
  -v /var/log:/var/log:ro \
  -v /var/run/fail2ban:/var/run/fail2ban \
  fail2ban-ui:latest
```

The web interface is then available at `http://localhost:8436`.

### Container management

```bash
podman start fail2ban-ui          # start
podman stop fail2ban-ui           # stop
podman logs -f fail2ban-ui        # follow logs
podman exec -it fail2ban-ui /bin/bash   # shell inside the container

# remove:
podman stop fail2ban-ui
podman rm fail2ban-ui
```

## Volume mounts


| Volume              | Required             | Access     | SELinux flag | Purpose                                          |
| ------------------- | -------------------- | ---------- | ------------ | ------------------------------------------------ |
| `/config`           | yes                  | read/write | `:Z`         | SQLite database, settings, SSH keys              |
| `/etc/fail2ban`     | local connector only | read/write | `:Z`         | Fail2ban configuration files                     |
| `/var/run/fail2ban` | local connector only | read/write | - (tmpfs)    | Fail2ban control socket                          |
| `/var/log`          | local connector only | read-only  | `:ro`        | System logs for automated log path tests         |
| GeoIP directory     | optional             | read-only  | `:ro`        | MaxMind databases, only for the MaxMind provider |


Details:

### `/config` - configuration and database storage

- Host path: `/opt/podman-fail2ban-ui`, or any preferred location.
- Stores the SQLite database (`fail2ban-ui.db`) with server configurations and ban events, application settings, and the `.ssh/` directory with the keys used for remote server connections.
- On SELinux-enabled systems, mount with the `:Z` flag.

### `/etc/fail2ban` - Fail2ban configuration

- Required only when managing a local Fail2ban instance.
- Read/write access is required for configuration management.
- Must contain the complete configuration that the Fail2ban daemon loads, including `fail2ban.conf`, `jail.conf` and the stock `action.d` and `filter.d` files. Fail2ban-UI validates this tree with `fail2ban-client -t` before it applies a change. A directory with only custom jails, filters or actions fails validation.
- On SELinux-enabled systems, mount with the `:Z` flag.

### `/var/run/fail2ban` - Fail2ban socket directory

- Required only for the local connector; provides access to the control socket `fail2ban.sock`.
- No SELinux flag is needed (tmpfs).

### `/var/log` - log files

- Required only for the local connector; mounted read-only (`:ro`).
- Used for the automatic log path tests when jails are enabled. If a test fails, the jail is auto-disabled to prevent Fail2ban daemon errors.

### GeoIP database (optional)

- Mount the directory containing `GeoLite2-Country.mmdb` read-only, for example to `/usr/share/GeoIP`. The container path must match the path configured in the UI.
- Only needed for the MaxMind provider. By default, Fail2ban-UI uses the built-in ip-api.com provider, which requires no local database.

## Configuration

### Environment variables


| Variable       | Default   | Description                                                                                                                                                |
| -------------- | --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PORT`         | `8080`    | Port of the web interface                                                                                                                                  |
| `BIND_ADDRESS` | `0.0.0.0` | Listen address. With host networking, set a specific IP, for example `127.0.0.1` or an internal interface IP, to keep the web UI off unprotected networks. |
| `CONTAINER`    | `true`    | Set automatically by the container; do not override                                                                                                        |


For the full list, including `CALLBACK_URL`, `CALLBACK_SECRET`, `BASE_PATH`, and OIDC, see [docs/configuration.md](../../docs/configuration.md).

### First launch

1. **Open the web interface** at `http://localhost:8080` (or your configured port).
2. **Add your first server**: on the dashboard, click **Manage servers**:
  - Local server: enable the local connector if Fail2ban runs on the same host.
  - Remote server: add a server over SSH or through an API agent.
3. **Configure the settings**
  - **Callback URL** (**General**): the URL every Fail2ban instance uses to send ban alerts back to the UI.
    - Local deployments: use the same port as Fail2ban-UI, for example `http://127.0.0.1:8080`.
    - Reverse proxy setups: use the TLS-terminated endpoint, for example `https://fail2ban.example.com`.
    - The callback URL updates automatically when you change the server port, as long as the default localhost pattern is in use.
  - **Callback secret** (**General**): an auto-generated 42-character secret that authenticates ban notification requests. The UI never displays the stored secret.
  - **GeoIP provider** (**Data and enrichment**): MaxMind (local database) or Built-in (ip-api.com). The default is Built-in.
  - **Maximum log lines** (**Alerts**): how many log lines to include in ban notifications (default: 50).
  - Email alerts, alert countries, language preferences, and the security settings as needed.

**Note:** A local Fail2ban service is optional. Fail2ban-UI can manage remote Fail2ban servers over SSH or API agents without a local Fail2ban installation in the container.

**Important:** The callback URL must be reachable from every Fail2ban instance, local and remote, that sends alerts. If you change the UI port, update the callback URL accordingly.

## Compose

For easier management, use a Compose file:

```yaml
services:
  fail2ban-ui:
    # Pre-built image from Docker Hub (default)
    image: swissmakers/fail2ban-ui:latest

    # Alternative: GitHub Container Registry
    # image: ghcr.io/swissmakers/fail2ban-ui:latest

    # Alternative: Swissmakers registry (fallback)
    # image: registry.swissmakers.ch/infra/fail2ban-ui:latest

    # Or build from source:
    # build:
    #   context: .
    #   dockerfile: Dockerfile

    container_name: fail2ban-ui
    # privileged: true  # needed only for a container-local Fail2ban instance
    #                   # (fail2ban.sock is owned by root); see the all-in-one example
    network_mode: host

    environment:
      # Port of the web interface (default: 8080)
      - PORT=8080

    volumes:
      # Required: SQLite database, application settings, and SSH keys
      - /opt/podman-fail2ban-ui:/config:Z
      # Required: validates log paths before enabling jails
      - /var/log:/var/log:ro

      # Required for a local Fail2ban instance: configuration directory
      - /etc/fail2ban:/etc/fail2ban:Z
      # Required for a local Fail2ban instance: control socket
      - /var/run/fail2ban:/var/run/fail2ban

      # Optional: MaxMind GeoIP databases (MaxMind provider only)
      #- /usr/share/GeoIP:/usr/share/GeoIP:ro

    restart: unless-stopped
```

```bash
docker-compose up -d      # start
docker-compose logs -f    # follow logs
docker-compose down       # stop
```

### All-in-one setup (Fail2ban + Fail2ban-UI)

For a fully containerized setup with both Fail2ban and Fail2ban-UI, use the all-in-one Compose example:

```bash
# Copy the example from the project root
cp ../docker-compose-allinone.example.yml docker-compose.yml

# Adjust in docker-compose.yml:
# - PORT for the UI
# - timezone (TZ)
# - volume paths

docker-compose up -d
```

Characteristics:

- Fail2ban (linuxserver/fail2ban) and Fail2ban-UI in a single Compose file
- Both containers share the same Fail2ban configuration directory and control socket
- `network_mode: host` for proper iptables integration

Volume structure:

```
./fail2ban-config/fail2ban  -> /config/fail2ban (fail2ban container)
./fail2ban-config/fail2ban  -> /etc/fail2ban (fail2ban-ui container)
./f2b-run                   -> /var/run/fail2ban (both containers)
./config                    -> /config (fail2ban-ui container)
```

**Important:**

- The fail2ban-ui container requires `privileged: true` in this setup to modify Fail2ban configs owned by root.
- Both containers must use `network_mode: host`.
- Ensure the SELinux labels are correct (`:z` or `:Z` flags).
- Use a Fail2ban image that keeps its complete configuration in the shared directory, such as linuxserver/fail2ban. Images that assemble `/etc/fail2ban` inside the container at startup, such as crazymax/fail2ban, only expose custom files in their data directory. Fail2ban-UI cannot validate or apply configuration for them.

See `docker-compose-allinone.example.yml` in the project root for the complete configuration.

## Fail2ban banaction configuration

### nftables vs. iptables

Modern distributions - Rocky Linux 9+, RHEL 9+, Fedora 36+, Debian 12+ - use **nftables** as the default firewall backend. When Fail2ban is configured with `iptables-multiport` or `iptables-allports`, it may fail with errors such as:

- `Extension multiport revision 0 not supported, missing kernel module?`
- `iptables v1.8.11 (nf_tables): RULE_INSERT failed (No such file or directory)`

Solution - switch Fail2ban to nftables-based actions:

1. Open the Fail2ban-UI web interface.
2. Go to **Settings -> Fail2ban defaults**.
3. Change **Ban action** from `iptables-multiport` to `nftables-multiport`.
4. Change **Ban action for all ports** from `iptables-allports` to `nftables-allports`.
5. Click **Save** and confirm in the **Change ban action** dialog. The UI restarts every jail so the new action loads; see [configuration.md](../../docs/configuration.md#global-fail2ban-defaults-ui-managed).

### Legacy iptables hosts (e.g. Synology DSM)

Some hosts, such as Synology DSM, still use legacy iptables. linuxserver/fail2ban runs `iptables` with the nftables backend, so its rules end up in a ruleset that the host does not use. Fail2ban and Fail2ban-UI report the ban, but no rule appears in `iptables -L -n` on the host.

Switch the iptables actions to the legacy binary, which the image already contains, and block with `DROP`. The default `REJECT` target is often missing from the DSM kernel, so the ban rule is never added:

1. Create `action.d/iptables.local` in the shared Fail2ban configuration directory:

   ```ini
   [Init]
   iptables = iptables-legacy <lockingopt>
   blocktype = DROP

   [Init?family=inet6]
   iptables = ip6tables-legacy <lockingopt>
   blocktype = DROP
   ```

2. Keep **Ban action** at `iptables-multiport` and **Ban action for all ports** at `iptables-allports`.
3. Restart the fail2ban container.

Check on the host that banned addresses appear in a chain named `f2b-<jail>`:

```bash
iptables -L -n | grep f2b-
```

### firewalld (RHEL, Rocky Linux)

For systems managed by `firewalld`, use:

- **Ban action**: `firewallcmd-rich-rules`
- **Ban action for all ports**: `firewallcmd-allports`

Alternatively, since firewalld uses the nftables backend by default on RHEL 9+, the `nftables-multiport` / `nftables-allports` actions also work.

Verify the firewall backend:

```bash
# nftables backend in use?
iptables --version
# "iptables v1.8.11 (nf_tables)" indicates the nftables backend

# firewalld active?
systemctl status firewalld
```

## SELinux configuration

With SELinux enabled, the optional modules below may be needed so the **container** can talk to the host Fail2ban socket and read the expected logs.

**Note:** This is separate from the **host** Fail2ban calling back to the UI with `curl`. For denials on `fail2ban_t` connecting to HTTP/HTTPS ports, see [docs/security.md](../../docs/security.md#selinux) - typically solved with `setsebool -P nis_enabled 1` on RHEL-family systems.

### Apply the pre-built policies

The policies are located in `./SELinux/`:

```bash
cd deployment/container/SELinux
semodule -i fail2ban-container-ui.pp
semodule -i fail2ban-container-client.pp
```

What the modules cover:

- `fail2ban-container-ui`: lets the container write the managed files under `/etc/fail2ban` and stat/read `/var/log/fail2ban.log`. The latter is required as soon as a jail uses Fail2ban's own log as `logpath` (e.g. the `recidive` jail): `fail2ban-client reload` stats every logpath while parsing the config, and a denial surfaces as `Have not found any log file for recidive jail`.
- `fail2ban-container-client`: lets the container connect to the host Fail2ban socket and read the monitored logs (`httpd_log_t`, `var_log_t`).

### Compile and install the policies manually

To modify or rebuild the SELinux rules:

```bash
cd deployment/container/SELinux

# Compile the module
checkmodule -M -m -o fail2ban-container-client.mod fail2ban-container-client.te

# Package the module
semodule_package -o fail2ban-container-client.pp -m fail2ban-container-client.mod

# Install the module
semodule -i fail2ban-container-client.pp
```

### Verification

```bash
semodule -l | grep fail2ban
```

Expected output:

- `fail2ban-container-ui`
- `fail2ban-container-client`

## Troubleshooting

### Fail2ban cannot ban IPs (nftables/firewalld issues)

If Fail2ban fails to ban IPs with errors related to iptables or multiport extensions, see [Fail2ban banaction configuration](#fail2ban-banaction-configuration) above.

### UI not accessible

1. Check whether the container is running:
  ```bash
   podman ps | grep fail2ban-ui
  ```
2. Check the container logs:
  ```bash
   podman logs fail2ban-ui
  ```
3. Verify the port is not blocked by the firewall:
  ```bash
   sudo firewall-cmd --list-ports
   sudo firewall-cmd --add-port=8080/tcp --permanent
   sudo firewall-cmd --reload
  ```
4. Check whether the process is running inside the container:
  ```bash
   podman exec -it fail2ban-ui ps aux | grep fail2ban-ui
  ```
5. Verify the port configuration: check the `PORT` environment variable and the container logs for the actual listening port.

### No servers configured

Symptoms: empty dashboard, no servers visible.

1. On the dashboard, click **Manage servers**.
2. If Fail2ban runs locally, click the local server, then **Enable**.
3. Add a remote server over SSH or an API agent.
4. Verify the server connection status.

### SSH connection issues

1. Verify that SSH key authentication works from the host:
  ```bash
   ssh -i /opt/podman-fail2ban-ui/.ssh/your_key user@remote-host
  ```
2. Verify the SSH user's permissions on the remote server:
  - sudo access for `fail2ban-client` and `systemctl restart fail2ban` (via sudoers)
  - filesystem ACLs on `/etc/fail2ban` for configuration file access
  - see [docs/security.md](../../docs/security.md#ssh-connector-hardening) for the recommended service-account setup
3. Check the key location: SSH keys belong in `/config/.ssh` inside the container, with permissions `600` (and the `.ssh` directory itself `700`).
4. Host keys: the connector uses `StrictHostKeyChecking=accept-new` with a persistent `known_hosts` next to the configured SSH key (e.g. `/config/.ssh/known_hosts`). The first connection records the remote host key; if the remote key ever CHANGES, connections fail on purpose: the server shows **Connection blocked** together with the new fingerprint. Verify the fingerprint on the remote host, then click **Accept new host key** under **Manage servers**. (Earlier versions disabled host-key verification entirely inside containers.)
5. ControlMaster sockets live in a private `ctl/` directory next to the SSH key (e.g. `/config/.ssh/ctl/`), not in `/tmp`. Stale sockets are cleaned up automatically.
6. Turn on **Debug log** under **Settings -> General** for detailed error messages.
7. Verify network connectivity: the container needs network access to the remote SSH servers. Check whether `--network=host` is in use, or configure the appropriate port mappings.

### Permission denied errors

1. Check the SELinux context on the volumes:
  ```bash
   ls -Z /opt/podman-fail2ban-ui
   ls -Z /etc/fail2ban
  ```
2. Apply the correct context if needed:
  ```bash
   chcon -Rt container_file_t /opt/podman-fail2ban-ui
  ```
3. Verify the mount flags: `:Z` for read/write volumes on SELinux systems, `:ro` for read-only volumes.

### Database errors

1. Check the database file permissions:
  ```bash
   ls -la /opt/podman-fail2ban-ui/fail2ban-ui.db
  ```
2. Verify the database integrity:
  ```bash
   # The image does not ship sqlite3: run the check on the host against the mounted /config directory.
   sqlite3 /opt/podman-fail2ban-ui/fail2ban-ui.db "PRAGMA integrity_check;"
  ```
3. Back up before any recovery attempt:
  ```bash
   cp /opt/podman-fail2ban-ui/fail2ban-ui.db /opt/podman-fail2ban-ui/fail2ban-ui.db.backup
  ```

## Contact and support

- Issues, contributions, and feature requests: [GitHub Issues](https://github.com/swissmakers/fail2ban-ui/issues)
- Enterprise support: [Swissmakers GmbH](https://swissmakers.ch)

