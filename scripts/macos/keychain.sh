# shellcheck shell=bash
# Sourced by scripts/macos-codesign.sh and scripts/macos-app.sh, never run.
#
# import_signing_identity <work dir>
#   Imports the code-signing identity in MACOS_CODESIGN_P12 (base64 .p12,
#   password MACOS_CODESIGN_P12_PASSWORD) into a throwaway keychain in the
#   work dir and puts that keychain first in the search list, so codesign
#   finds the identity and its chain. Sets:
#     signing_keychain       the keychain's path; delete it on exit with
#                            `security delete-keychain "$signing_keychain"`
#     signing_identity       the identity's SHA-1, as codesign --sign takes it
#     signing_identity_line  find-identity's line for it, with its name

import_signing_identity() {
    local work="$1" password existing
    : "${MACOS_CODESIGN_P12:?MACOS_CODESIGN_P12 is not set}"
    : "${MACOS_CODESIGN_P12_PASSWORD:?MACOS_CODESIGN_P12_PASSWORD is not set}"
    signing_keychain="$work/signing.keychain-db"
    password="$(openssl rand -hex 24)"

    printf '%s' "$MACOS_CODESIGN_P12" | base64 --decode > "$work/identity.p12"
    security create-keychain -p "$password" "$signing_keychain"
    security set-keychain-settings -lut 3600 "$signing_keychain"
    security unlock-keychain -p "$password" "$signing_keychain"
    security import "$work/identity.p12" -k "$signing_keychain" -P "$MACOS_CODESIGN_P12_PASSWORD" \
        -T /usr/bin/codesign -f pkcs12 >/dev/null
    rm -f "$work/identity.p12"
    # Let codesign use the key without a GUI prompt.
    security set-key-partition-list -S apple-tool:,apple: -s -k "$password" "$signing_keychain" >/dev/null
    # codesign finds identities and their chains through the search list.
    existing="$(security list-keychains -d user | tr -d '"' | xargs)"
    # shellcheck disable=SC2086 # the existing keychains are separate arguments
    security list-keychains -d user -s "$signing_keychain" $existing

    # Without -v, find-identity also lists identities whose root isn't
    # trusted on this runner, which an internal CA's isn't. The keychain
    # holds one identity.
    signing_identity_line="$(security find-identity "$signing_keychain" | awk '/^ *[0-9]+\) [0-9A-F]{40} /{print; exit}')"
    signing_identity="$(awk '{print $2}' <<<"$signing_identity_line")"
    if [[ -z "$signing_identity" ]]; then
        echo "no signing identity in MACOS_CODESIGN_P12" >&2
        return 1
    fi
}
