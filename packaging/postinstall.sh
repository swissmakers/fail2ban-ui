#!/bin/sh
# Fail2ban UI - A Swiss made, management interface for Fail2ban.
#
# Copyright (C) 2026 Swissmakers GmbH (https://swissmakers.ch)
# Licensed under the GNU Affero General Public License, Version 3 (AGPL-3.0)

set -e
[ -d /run/systemd/system ] || exit 0
systemctl daemon-reload
# Only an update finds the service running, a new installation is started by the administrator
systemctl try-restart fail2ban-ui.service || true
