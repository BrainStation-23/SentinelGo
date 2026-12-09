#!/bin/sh
# SentinelGo .deb/.rpm postinstall (#627), on every install and upgrade.
#
# An enrollment token in the installer's environment is saved for the agent:
#
#   sudo SENTINELGO_ENROLLMENT_TOKEN=<token> \
#        SENTINELGO_CONSOLE_URL=https://console.example.com \
#        apt install ./sentinelgo-linux-amd64.deb
#
# (or SENTINELGO_SERVER_URL and SENTINELGO_ANON_KEY instead of the console).
# The token can also come later, from /etc/sentinelgo/enrollment.json: the
# agent waits for one. `sentinelgo enroll` does nothing for an agent that is
# already configured (an upgrade). A failed enrollment step never fails the
# install: preinstall stopped the agent, and the service must come back.
set -e
BIN=/opt/sentinelgo/sentinelgo

# dpkg runs this with "abort-remove" when preremove refused the removal
# (uninstall protection, #623 review): nothing was removed and the agent
# still runs, so there is nothing to do.
if [ "${1:-}" = "abort-remove" ]; then
    exit 0
fi

chown root:root /opt/sentinelgo "$BIN"
chmod 755 /opt/sentinelgo "$BIN"

if [ -n "${SENTINELGO_ENROLLMENT_TOKEN:-}" ]; then
    if [ -n "${SENTINELGO_CONSOLE_URL:-}" ]; then
        set -- -console "$SENTINELGO_CONSOLE_URL"
    else
        set -- -server-url "${SENTINELGO_SERVER_URL:-}" -anon-key "${SENTINELGO_ANON_KEY:-}"
    fi
    # The token goes through stdin, so it never shows in the process list.
    printf '%s\n' "$SENTINELGO_ENROLLMENT_TOKEN" | "$BIN" enroll -token - "$@" ||
        echo "sentinelgo: saving the enrollment token failed; the agent waits for one in /etc/sentinelgo/enrollment.json" >&2
fi

# Writes /etc/systemd/system/sentinelgo.service, enables and starts it. A
# container or chroot without systemd gets the binary only.
if [ -d /run/systemd/system ]; then
    "$BIN" -install
else
    echo "sentinelgo: systemd isn't running; start the agent later with: $BIN -install" >&2
fi
exit 0
