#!/usr/bin/env bash
# Fail2ban UI - A Swiss made, management interface for Fail2ban.
#
# Copyright (C) 2026 Swissmakers GmbH (https://swissmakers.ch)
# Licensed under the GNU Affero General Public License, Version 3 (AGPL-3.0)
#
# Builds the RPM and DEB of Fail2ban-UI for amd64 and arm64 into dist/. Needs Go

set -euo pipefail
cd "$(dirname "$0")/.."

NFPM="github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.2"
VERSION="$(sed -n 's/^const Version = "\(.*\)"$/\1/p' internal/version/version.go)"
[ -n "$VERSION" ] || { echo "Could not read the version from internal/version/version.go" >&2; exit 1; }
if [ -n "${TAG:-}" ] && [ "$TAG" != "v$VERSION" ]; then
    echo "Tag $TAG does not match version $VERSION in internal/version/version.go" >&2
    exit 1
fi
export VERSION
for ARCH in amd64 arm64; do
    export ARCH
    CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath -buildvcs=false -ldflags='-s -w' \
        -o "dist/linux-$ARCH/fail2ban-ui" ./cmd/server/main.go
    # nfpm can need a newer Go than the one go.mod names, which only applies to the binary above
    for format in rpm deb; do GOTOOLCHAIN=auto go run "$NFPM" package --config packaging/nfpm.yaml --packager $format --target dist/; done
done
ls -1 dist/*.rpm dist/*.deb
