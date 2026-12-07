#!/bin/sh
# SentinelGo .deb/.rpm preinstall (#627): stop a running agent so its binary
# can be replaced (an upgrade, or a switch between the full and read-only
# packages). Nothing to stop on a first install.
if [ -d /run/systemd/system ]; then
    systemctl stop sentinelgo.service >/dev/null 2>&1 || true
fi
exit 0
