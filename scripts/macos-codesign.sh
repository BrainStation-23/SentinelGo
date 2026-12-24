#!/usr/bin/env bash
# Signs macOS agent binaries with the certificate in MACOS_CODESIGN_P12 (#352).
#
# Usage (macOS only, run by the release workflow's sign job):
#   MACOS_CODESIGN_P12=<base64 .p12> MACOS_CODESIGN_P12_PASSWORD=<password> \
#     scripts/macos-codesign.sh dist/sentinelgo-darwin-amd64 dist/sentinelgo-darwin-arm64
#
# The .p12 holds one code-signing identity: a certificate (with the
# codeSigning extended key usage), its private key and, ideally, the CA
# certificates above it, so the signature embeds the chain. Today that is a
# certificate from our internal CA, whose root MDM installs on managed Macs,
# or a Developer ID Application identity. Developer ID signatures also get
# Apple's secure timestamp, so scripts/macos-notarize.sh can notarize them.
#
# The identifier is the App ID registered in the Apple Developer account
# (#491) and never changes: profiles that grant the agent permissions (Full
# Disk Access, notifications) pin it with the certificate.
#
# The certificate is imported into a throwaway keychain that is deleted on
# exit, so nothing outlives the job.
set -euo pipefail

IDENTIFIER="com.brainstation-23.sentinelgo"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "macos-codesign: needs macOS (codesign)" >&2
    exit 1
fi
if [[ $# -eq 0 ]]; then
    echo "usage: $0 <binary>..." >&2
    exit 2
fi
# shellcheck source=scripts/macos/keychain.sh
source "$(dirname "$0")/macos/keychain.sh"

work="$(mktemp -d)"
signing_keychain=""
cleanup() {
    if [[ -n "$signing_keychain" ]]; then
        security delete-keychain "$signing_keychain" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

import_signing_identity "$work"
keychain="$signing_keychain" identity="$signing_identity" line="$signing_identity_line"
echo "Signing with identity $identity"

# Notarization needs Apple's secure timestamp, and Apple's timestamp server
# only stamps signatures made with Apple-issued certificates. So a Developer
# ID identity gets one; an internal CA's doesn't.
timestamp="--timestamp=none"
if [[ "$line" == *'"Developer ID Application: '* ]]; then
    timestamp="--timestamp"
    echo "Developer ID identity: adding Apple's secure timestamp"
fi

for bin in "$@"; do
    # The hardened runtime is required for notarization. The agent only loads
    # system frameworks, which it allows, so it needs no entitlements.
    codesign --force --sign "$identity" --keychain "$keychain" \
        --identifier "$IDENTIFIER" --options runtime "$timestamp" "$bin"
    codesign --verify --strict --verbose=2 "$bin"
    codesign -dv --verbose=2 "$bin" 2>&1 | grep -E '^(Identifier|Authority|TeamIdentifier|Timestamp|CodeDirectory)='
    codesign -d -r- "$bin" 2>&1 | grep '^designated'
done
