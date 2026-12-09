#!/bin/sh
# SentinelGo .deb/.rpm preremove (#627). On removal (dpkg: "remove", rpm:
# 0 packages left) stop and remove the service and the DLP helpers. On an
# upgrade (dpkg: "upgrade", rpm: 1) do nothing: the new package's scripts
# restart the agent.
#
# With uninstall protection on (#566) the removal needs the device's
# uninstall token from the console, as the MSI does:
#
#   sudo SENTINELGO_UNINSTALL_TOKEN=<token> apt remove sentinelgo
#
# Without the right token this script fails, so dpkg or rpm keeps the
# package and the agent keeps running; before, the binary was deleted and
# the unit left enabled behind it (#623 review). The token goes through
# stdin, so it never shows in the process list. Any other failure never
# blocks the removal.
BIN=/opt/sentinelgo/sentinelgo
case "$1" in
    remove | 0)
        [ -x "$BIN" ] || exit 0
        printf '%s\n' "${SENTINELGO_UNINSTALL_TOKEN:-}" | "$BIN" uninstall-check -token -
        if [ $? -eq 1 ]; then
            echo "sentinelgo: uninstall protection is on; remove the package with the device's uninstall token from the console: sudo SENTINELGO_UNINSTALL_TOKEN=<token> apt remove sentinelgo (or dnf remove / rpm -e)" >&2
            exit 1
        fi
        if [ -d /run/systemd/system ]; then
            printf '%s\n' "${SENTINELGO_UNINSTALL_TOKEN:-}" | "$BIN" -uninstall -uninstall-token - ||
                echo "sentinelgo: removing the service failed; remove /etc/systemd/system/sentinelgo.service by hand" >&2
        fi
        ;;
esac
exit 0
