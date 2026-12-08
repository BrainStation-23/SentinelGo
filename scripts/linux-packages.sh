#!/usr/bin/env bash
# Builds the generic Linux packages (#627): .deb and .rpm for amd64 and
# arm64, of the full build and the read-only build (#547), from the release
# binaries in <dir>:
#
#   scripts/linux-packages.sh v4.1.0 dist
#
# reads   dist/sentinelgo[-readonly]-linux-{amd64,arm64}
# writes  dist/sentinelgo[-readonly]-linux-{amd64,arm64}.{deb,rpm}
#
# Each package installs the binary at /opt/sentinelgo/sentinelgo and creates
# /etc/sentinelgo (root only), where configuration management can put
# enrollment.json. Its scripts (installer/linux/) stop the agent before an
# upgrade, save an enrollment token from the installer's environment, and
# install the systemd service with `sentinelgo -install`, the same code path
# as install.sh. There is no config.json: the agent enrolls on first start.
# The two builds' packages conflict (they install the same file); switching
# replaces one with the other, like the macOS packages.
#
# nfpm is pure Go, so this runs on any host with Go. Its version is pinned
# in tools/nfpm/go.mod, where Dependabot updates it.
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <tag> <dir>" >&2
    exit 2
fi
tag="$1" dir="$2"
if [[ ! "$tag" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    echo "linux-packages: $tag is not a vMAJOR.MINOR.PATCH tag" >&2
    exit 2
fi
version="${BASH_REMATCH[1]}"
root="$(cd "$(dirname "$0")/.." && pwd)"
scripts="$root/installer/linux"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
nfpm="$work/bin/nfpm"
CGO_ENABLED=0 go -C "$root/tools/nfpm" build -o "$nfpm" github.com/goreleaser/nfpm/v2/cmd/nfpm

for flavor in full readonly; do
    if [[ "$flavor" == full ]]; then
        name=sentinelgo other=sentinelgo-readonly summary="SentinelGo agent"
    else
        name=sentinelgo-readonly other=sentinelgo summary="SentinelGo agent (read-only build)"
    fi
    for arch in amd64 arm64; do
        bin="$dir/$name-linux-$arch"
        if [[ ! -f "$bin" ]]; then
            echo "linux-packages: $bin is missing" >&2
            exit 1
        fi
        # The binary must be the build and target the package is named for.
        # `go version -m` reads both without running it (arm64 on an amd64
        # host). Captured first: with pipefail, `cmd | grep -q` can fail on
        # SIGPIPE.
        info="$(go version -m "$bin")"
        tags=no
        if grep -Eq $'^\tbuild\t-tags=([^ ]*,)?readonly(,|$)' <<<"$info"; then tags=yes; fi
        if [[ "$tags" != "$([[ "$flavor" == readonly ]] && echo yes || echo no)" ]] ||
            ! grep -q $'^\tbuild\tGOOS=linux$' <<<"$info" ||
            ! grep -q $'^\tbuild\tGOARCH='"$arch"'$' <<<"$info"; then
            printf '%s\n' "$info" >&2
            echo "linux-packages: $bin is not the $flavor linux/$arch build" >&2
            exit 1
        fi

        cat > "$work/nfpm.yaml" <<EOF
name: $name
arch: $arch
platform: linux
version: $version
version_schema: semver
section: admin
priority: optional
maintainer: SentinelGo maintainers
vendor: BrainStation-23
homepage: https://github.com/BrainStation-23/SentinelGo
license: Apache-2.0
description: |-
  $summary
  Reports the device's inventory and compliance state to a SentinelOps
  console. The agent enrolls on first start with a token from the
  installer's environment or /etc/sentinelgo/enrollment.json.
conflicts: [$other]
replaces: [$other]
contents:
  - src: $bin
    dst: /opt/sentinelgo/sentinelgo
    file_info: {mode: 0755, owner: root, group: root}
  - dst: /opt/sentinelgo
    type: dir
    file_info: {mode: 0755, owner: root, group: root}
  - dst: /etc/sentinelgo
    type: dir
    file_info: {mode: 0700, owner: root, group: root}
scripts:
  preinstall: $scripts/preinstall.sh
  postinstall: $scripts/postinstall.sh
  preremove: $scripts/preremove.sh
  postremove: $scripts/postremove.sh
rpm:
  scripts:
    posttrans: $scripts/posttrans.sh
EOF
        for packager in deb rpm; do
            out="$dir/$name-linux-$arch.$packager"
            "$nfpm" package --config "$work/nfpm.yaml" --packager "$packager" --target "$out"
        done
    done
done
