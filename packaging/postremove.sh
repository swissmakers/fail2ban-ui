#!/bin/sh
# Fail2ban UI - A Swiss made, management interface for Fail2ban.
#
# Copyright (C) 2026 Swissmakers GmbH (https://swissmakers.ch)
# Licensed under the GNU Affero General Public License, Version 3 (AGPL-3.0)

set -e
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
