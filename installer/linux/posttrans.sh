#!/bin/sh
# SentinelGo .rpm posttrans (#623 review): runs once the whole transaction
# is done. Switching between the full and read-only packages (dnf swap, or
# rpm -U, where each obsoletes the other) runs this package's postinstall
# first, then the old package's preremove with 0 packages of its name
# left, which uninstalls the service the new package had just installed.
# Put it back. Without a switch the unit is there and nothing happens.
# Debian has no such step and needs none: dpkg removes the conflicting
# package before it unpacks the new one.
BIN=/opt/sentinelgo/sentinelgo
UNIT=/etc/systemd/system/sentinelgo.service
if [ -x "$BIN" ] && [ -d /run/systemd/system ] && [ ! -f "$UNIT" ]; then
    "$BIN" -install ||
        echo "sentinelgo: reinstalling the service failed; start the agent with: $BIN -install" >&2
fi
exit 0
