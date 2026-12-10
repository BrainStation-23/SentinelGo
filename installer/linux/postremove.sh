#!/bin/sh
# SentinelGo .deb/.rpm postremove (#627). A removal keeps the agent's
# identity and settings in /opt/sentinelgo/.sentinelgo, as the MSI does, so
# installing again resumes as the same agent. Purging the .deb (dpkg:
# "purge") deletes them, and the admin token file /etc/sentinelgo/
# enrollment.json, which holds a token (#623 review); rpm has no purge, so
# remove both directories by hand.
case "$1" in
    purge)
        rm -rf /opt/sentinelgo/.sentinelgo
        rmdir /opt/sentinelgo 2>/dev/null || true
        rm -f /etc/sentinelgo/enrollment.json
        rmdir /etc/sentinelgo 2>/dev/null || true
        ;;
esac
exit 0
