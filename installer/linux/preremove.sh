#!/bin/sh
# SentinelGo .deb/.rpm preremove (#627). On removal (dpkg: "remove", rpm:
# 0 packages left) stop and remove the service and the DLP helpers. On an
# upgrade (dpkg: "upgrade", rpm: 1) do nothing: the new package's scripts
# restart the agent. A failure here never blocks the removal.
case "$1" in
    remove | 0)
        if [ -x /opt/sentinelgo/sentinelgo ] && [ -d /run/systemd/system ]; then
            /opt/sentinelgo/sentinelgo -uninstall ||
                echo "sentinelgo: removing the service failed; remove /etc/systemd/system/sentinelgo.service by hand" >&2
        fi
        ;;
esac
exit 0
