#!/bin/sh
# SentinelGo .deb/.rpm postremove (#627). A removal keeps the agent's
# identity and settings in /opt/sentinelgo/.sentinelgo, as the MSI does, so
# installing again resumes as the same agent. Purging the .deb (dpkg:
# "purge") deletes them; rpm has no purge, so remove the directory by hand.
case "$1" in
    purge)
        rm -rf /opt/sentinelgo/.sentinelgo
        rmdir /opt/sentinelgo 2>/dev/null || true
        ;;
esac
exit 0
