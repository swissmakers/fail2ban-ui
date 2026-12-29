#!/usr/bin/env bash
# Fail2ban UI - A Swiss made, management interface for Fail2ban.
#
# Copyright (C) 2026 Swissmakers GmbH (https://swissmakers.ch)
# Licensed under the GNU Affero General Public License, Version 3 (AGPL-3.0)
#
# Installs the package next to Fail2ban in a fresh systemd container, connects the local server, bans and unbans an
# address through the UI and removes the package again. Needs root and Podman

set -euo pipefail

system="${1:-}"
packages="$(cd "${2:-dist}" && pwd)"
case "$system" in
    el9) image=docker.io/rockylinux/rockylinux:9-ubi-init ;;
    el10) image=docker.io/rockylinux/rockylinux:10-ubi-init ;;
    bookworm | trixie) base=docker.io/library/debian:$system ;;
    noble) base=docker.io/library/ubuntu:24.04 ;;
    *) echo "usage: $0 el9|el10|bookworm|trixie|noble [directory with the packages]" >&2; exit 1 ;;
esac
if [ -n "${base:-}" ]; then
    image="localhost/fail2ban-ui-test:$system"
    podman build -q -t "$image" - >/dev/null <<CONTAINERFILE
FROM $base
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv && rm -f /usr/sbin/policy-rc.d
CONTAINERFILE
fi

name="fail2ban-ui-test-$system"
trap 'podman rm -f "$name" >/dev/null 2>&1' EXIT
podman rm -f "$name" >/dev/null 2>&1 || true
podman run -d --name "$name" --privileged --systemd=always -v "$packages:/packages:ro" "$image" /sbin/init >/dev/null
for _ in $(seq 60); do
    case "$(podman exec "$name" systemctl is-system-running 2>/dev/null || true)" in running | degraded) break ;; esac
    sleep 1
done
podman exec "$name" systemctl stop dnf-makecache.timer dnf-makecache.service apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true

podman exec -i -e DEBIAN_FRONTEND=noninteractive "$name" bash -euo pipefail <<'TEST' || {
trap 'echo "failed at line $LINENO" >&2' ERR
if command -v dnf >/dev/null; then
    dnf -y -q install epel-release
    dnf -y -q install fail2ban-server "/packages/"fail2ban-ui-*."$(uname -m)".rpm
else
    apt-get update -qq
    apt-get install -y -qq fail2ban "/packages/"fail2ban-ui_*_"$(dpkg --print-architecture)".deb >/dev/null
fi
# One jail without a firewall action, so the test only depends on Fail2ban itself
touch /var/log/fail2ban-ui-test.log
printf '[DEFAULT]\nbackend = polling\n[sshd]\nenabled = false\n[ui-test]\nenabled = true\nfilter = sshd\nlogpath = /var/log/fail2ban-ui-test.log\naction =\n' > /etc/fail2ban/jail.d/zz-ui-test.local
systemctl restart fail2ban
[ "$(systemctl is-active fail2ban-ui || true)" = inactive ]
systemctl enable --now fail2ban-ui

api=http://127.0.0.1:8080
for _ in $(seq 30); do curl -fs -o /dev/null "$api/healthz" && break; sleep 1; done
curl -fsS "$api/" | grep -i 'fail2ban' >/dev/null
curl -fsS "$api/api/version" | jq -e '.version' >/dev/null
if curl -fs -m 3 -o /dev/null "http://$(hostname -I | cut -d' ' -f1):8080/healthz"; then echo "answers on other addresses" >&2; exit 1; fi
echo "PASS installation, start and version $(curl -fsS "$api/api/version" | jq -r .version)"

server="$(curl -fsS "$api/api/servers" | jq -c '[.servers[] | select(.type == "local")][0] | .enabled = true | .isDefault = true')"
[ "$server" != null ] || server='{"name":"Local","type":"local","socketPath":"/var/run/fail2ban/fail2ban.sock","enabled":true,"isDefault":true}'
id="$(curl -fsS -X POST -H 'Content-Type: application/json' -d "$server" "$api/api/servers" | jq -r '.server.id')"
for _ in $(seq 30); do curl -fs "$api/api/summary?serverId=$id" | jq -e '.jails[]? | select(.jailName == "ui-test")' >/dev/null && break; sleep 1; done
echo "PASS local Fail2ban connected"

change() {
    local operation state
    operation="$(curl -fsS -X POST "$api/api/jails/ui-test/$1/203.0.113.10?serverId=$id" | jq -r .operation.id)"
    for _ in $(seq 60); do
        state="$(curl -fsS "$api/api/operations/$operation" | jq -r '.operation.state // .state')"
        case "$state" in succeeded) return 0 ;; failed | cancelled) break ;; esac
        sleep 1
    done
    echo "$1 ended as $state" >&2
    return 1
}
change ban
fail2ban-client status ui-test | grep '203\.0\.113\.10' >/dev/null
change unban
[ "$(fail2ban-client status ui-test | grep -c '203\.0\.113\.10' || true)" = 0 ]
echo "PASS ban and unban"

if command -v dnf >/dev/null; then dnf -y -q remove fail2ban-ui; else apt-get remove -y -qq fail2ban-ui >/dev/null; fi
[ "$(systemctl is-active fail2ban-ui || true)" != active ]
[ -s /var/lib/fail2ban-ui/fail2ban-ui.db ]
systemctl is-active -q fail2ban
echo "PASS removal keeps the data and Fail2ban"
TEST
    podman exec "$name" journalctl --no-pager -n 60 -u fail2ban-ui -u fail2ban >&2 || true
    exit 1
}
