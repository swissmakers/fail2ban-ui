#!/bin/sh
# Fail2ban UI - A Swiss made, management interface for Fail2ban.
#
# Copyright (C) 2026 Swissmakers GmbH (https://swissmakers.ch)
# Licensed under the GNU Affero General Public License, Version 3 (AGPL-3.0)

set -e
# RPM passes 0 and dpkg passes "remove" when the package goes away, everything else is an update
case "${1:-}" in
    0 | remove) if [ -d /run/systemd/system ]; then systemctl disable --now fail2ban-ui.service || true; fi ;;
esac
