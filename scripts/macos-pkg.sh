#!/usr/bin/env bash
# Builds the generic macOS distribution package (#352):
# sentinelgo-darwin-universal.pkg, which MDM installs on every Mac with
# InstallEnterpriseApplication (Compliance-OS#555), and the read-only build's
# sentinelgo-readonly-darwin-universal.pkg (#550), for third-party MDM
# (Compliance-OS#1082).
#
# Usage (macOS only, run by the release workflow's pkg job):
#   [MACOS_INSTALLER_P12=<base64 .p12> MACOS_INSTALLER_P12_PASSWORD=<password>] \
#   [APPLE_NOTARY_KEY_P8=... APPLE_NOTARY_KEY_ID=... APPLE_NOTARY_ISSUER_ID=...] \
#     scripts/macos-pkg.sh v4.1.0 dist/sentinelgo-darwin-amd64 dist/sentinelgo-darwin-arm64 \
#       dist/sentinelgo-darwin-universal.pkg
#
#   MACOS_APP_BUNDLE=build/app/SentinelGo.app \
#     scripts/macos-pkg.sh v4.1.0 dist/sentinelgo-darwin-amd64-app dist/sentinelgo-darwin-arm64-app \
#       dist/sentinelgo-darwin-universal.pkg
#
# The output name sets the build: sentinelgo-<flavor>-darwin-universal.pkg
# must hold that flavor's binaries (their `-version` says which), and
# sentinelgo-darwin-universal.pkg the full build's. Both have the same
# package identifier, so installing one replaces the other.
#
# The package:
#   - holds one universal binary at /opt/sentinelgo/sentinelgo, made with
#     lipo from the two binaries the sign job already code-signed (each slice
#     keeps its signature);
#   - or, for the full build with MACOS_APP_BUNDLE (#693), the app bundle
#     scripts/macos-app.sh built, at /opt/sentinelgo/SentinelGo.app. Its
#     executable must be exactly the lipo of the two given binaries, the
#     sentinelgo-darwin-<arch>-app files the release publishes for
#     self-updates. The bundle is installed where it is, never relocated
#     onto another copy with the same bundle ID. `-install` from the bundle
#     then removes the bare binary; from the bare binary (the read-only
#     package over a bundle Mac), it removes the bundle;
#   - has no config.json: the agent enrolls on first start from the MDM
#     managed preferences com.sentinelgo.agent (#360, Compliance-OS#543),
#     or, for a console download named SentinelGo-<console host>_<code>.pkg,
#     from the code in its file name (#612): postinstall passes the package
#     path ($1) to `sentinelgo enroll -from-installer`, which saves the code
#     unless the agent is already configured. Managed preferences still win;
#   - stops a running agent before the files are replaced (preinstall), and
#     installs and starts the launchd job with `sentinelgo -install`
#     (postinstall), the same code path as installation-doc/install.sh, so the
#     plist arguments live in one place (cmd/sentinelgo/service/launchd.go).
#
# Signing: MDM only installs packages signed with a Developer ID Installer
# certificate. With MACOS_INSTALLER_P12 the package is signed with productsign
# and, when the notary key is set, notarized and stapled. Without it the
# package is built unsigned, with a warning, and the script prints
# signed=false so the release leaves it out of sentinelgo-installers.json.
#
# Prints signed=true|false, and writes it to $GITHUB_OUTPUT when that is set.
set -euo pipefail

IDENTIFIER="com.sentinelgo.agent" # the package receipt; Compliance-OS pkg.ts and installer-metadata.ts use the same
MIN_MACOS="11.0"                  # Go 1.23+ binaries need macOS 11

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "macos-pkg: needs macOS (lipo, pkgbuild, productbuild)" >&2
    exit 1
fi
if [[ $# -ne 4 ]]; then
    echo "usage: $0 <tag> <darwin-amd64> <darwin-arm64> <out.pkg>" >&2
    exit 2
fi
tag="$1" amd64="$2" arm64="$3" out="$4"
if [[ ! "$tag" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    echo "macos-pkg: $tag is not a vMAJOR.MINOR.PATCH tag" >&2
    exit 2
fi
version="${BASH_REMATCH[1]}"
case "$(basename "$out")" in
    sentinelgo-darwin-universal.pkg) flavor=full title="SentinelGo Agent" ;;
    sentinelgo-readonly-darwin-universal.pkg) flavor=readonly title="SentinelGo Agent (readonly)" ;;
    *)
        echo "macos-pkg: $out must be named sentinelgo[-readonly]-darwin-universal.pkg" >&2
        exit 2
        ;;
esac
app="${MACOS_APP_BUNDLE:-}"
if [[ -n "$app" && "$flavor" != full ]]; then
    echo "macos-pkg: MACOS_APP_BUNDLE is for the full build's package only" >&2
    exit 2
fi
if [[ -n "$app" && ! -f "$app/Contents/MacOS/sentinelgo" ]]; then
    echo "macos-pkg: $app isn't the agent's app bundle (no Contents/MacOS/sentinelgo)" >&2
    exit 2
fi

emit_signed() {
    echo "signed=$1"
    if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
        echo "signed=$1" >> "$GITHUB_OUTPUT"
    fi
}

work="$(mktemp -d)"
keychain="$work/installer.keychain-db"
cleanup() {
    security delete-keychain "$keychain" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

# ── Payload: the app bundle, or the universal binary ────────────────────────
root="$work/root"
mkdir -p "$root/opt/sentinelgo"
chmod 755 "$root/opt/sentinelgo"
if [[ -n "$app" ]]; then
    installed="/opt/sentinelgo/SentinelGo.app"
    bin="$installed/Contents/MacOS/sentinelgo"
    ditto "$app" "$root$installed"
    # The bundle's executable must be the published -app binaries, which the
    # updater later drops into this same frame.
    for pair in "x86_64:$amd64" "arm64:$arm64"; do
        lipo -thin "${pair%%:*}" -output "$work/slice" "$root$bin"
        cmp "$work/slice" "${pair#*:}" ||
            { echo "macos-pkg: the bundle's ${pair%%:*} slice isn't ${pair#*:}" >&2; exit 1; }
    done
    codesign --verify --strict --deep --all-architectures --verbose=2 "$root$installed"
else
    installed="/opt/sentinelgo/sentinelgo"
    bin="$installed"
    lipo -create -output "$root$bin" "$amd64" "$arm64"
    chmod 755 "$root$bin"
fi
lipo -info "$root$bin"
# The binary must be the build the package is named for. (Captured first,
# for the same SIGPIPE reason as below.)
built="$("$root$bin" -version 2>&1 || true)"
if ! grep -qx "Build flavor: $flavor" <<<"$built"; then
    printf '%s\n' "$built" >&2
    echo "macos-pkg: the binaries are not the $flavor build" >&2
    exit 1
fi
# Certificate-signed slices must still verify after lipo. Unsigned builds have
# nothing to check: Go's linker gives the arm64 slice an ad-hoc signature and
# leaves amd64 unsigned, and the agent signs the binary ad-hoc at install. So
# only an Authority (a certificate) on the input means the release signed it.
# (Captured first: under pipefail, `codesign | grep -q` can fail on SIGPIPE
# and would then skip the check on a signed build.) The bundle was verified
# above.
sig="$(codesign -dv --verbose=2 "$amd64" 2>&1 || true)"
if [[ -z "$app" ]] && grep -q '^Authority=' <<<"$sig"; then
    codesign --verify --strict --all-architectures --verbose=2 "$root$bin"
fi

# ── Scripts ──────────────────────────────────────────────────────────────────
scripts="$work/scripts"
mkdir -p "$scripts"
cat > "$scripts/preinstall" <<'EOF'
#!/bin/sh
# Stop a running agent so its binary can be replaced. Not an error when none.
launchctl bootout system/com.sentinelgo.agent >/dev/null 2>&1 || true
exit 0
EOF
# The payload's paths come first; the rest is the same for both layouts.
{
    echo '#!/bin/sh'
    echo 'set -e'
    echo "PAYLOAD=$installed"
    echo "BIN=$bin"
} > "$scripts/postinstall"
cat >> "$scripts/postinstall" <<'EOF'
chown root:wheel /opt/sentinelgo
chown -R root:wheel "$PAYLOAD"
chmod 755 /opt/sentinelgo "$BIN"
# A console download carries its enrollment code and the console's address
# in its file name (#612); $1 is the package being installed. Does nothing
# (exit 0) for any other name, or an agent that already has a config. A
# failure here (a bad code, an unreadable config on an upgrade) must not
# stop the install: preinstall already stopped the agent, and without the
# step below the device would be left with none running.
"$BIN" enroll -from-installer "$1" ||
  echo "sentinelgo: enroll -from-installer failed; installing without the package's code" >&2
# Writes /Library/LaunchDaemons/com.sentinelgo.agent.plist for $BIN,
# bootstraps and starts it, keeps a Developer ID signature (signs ad-hoc
# otherwise; never inside the bundle), and removes the other layout.
"$BIN" -install
EOF
chmod 755 "$scripts/preinstall" "$scripts/postinstall"

# ── Component and product packages ───────────────────────────────────────────
component=()
if [[ -n "$app" ]]; then
    # pkgbuild makes a bundle relocatable by default: Installer would then
    # look the bundle ID up and update any SentinelGo.app it finds elsewhere
    # on the disk instead of installing this one where launchd expects it.
    # Version checks are off too: the frame has no per-release version.
    pkgbuild --analyze --root "$root" "$work/component.plist"
    rel="$(plutil -extract 0.RootRelativeBundlePath raw -o - "$work/component.plist" 2>/dev/null || true)"
    if [[ "${rel#./}" != "opt/sentinelgo/SentinelGo.app" ]]; then
        echo "macos-pkg: pkgbuild found the bundle at '${rel:-nothing}', not opt/sentinelgo/SentinelGo.app" >&2
        plutil -p "$work/component.plist" >&2 || true
        exit 1
    fi
    if plutil -extract 1 raw -o - "$work/component.plist" >/dev/null 2>&1; then
        echo "macos-pkg: the payload holds more than one bundle" >&2
        exit 1
    fi
    plutil -replace 0.BundleIsRelocatable -bool NO "$work/component.plist"
    plutil -replace 0.BundleIsVersionChecked -bool NO "$work/component.plist"
    plutil -replace 0.BundleOverwriteAction -string upgrade "$work/component.plist"
    component=(--component-plist "$work/component.plist")
fi
# (The +-form: bash 3.2 calls an empty array unbound under set -u.)
pkgbuild --root "$root" ${component[@]+"${component[@]}"} --scripts "$scripts" --identifier "$IDENTIFIER" \
    --version "$version" --install-location / --ownership recommended \
    "$work/sentinelgo.pkg"

cat > "$work/Distribution" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>$title $version</title>
    <options customize="never" require-scripts="true" hostArchitectures="x86_64,arm64"/>
    <volume-check>
        <allowed-os-versions>
            <os-version min="$MIN_MACOS"/>
        </allowed-os-versions>
    </volume-check>
    <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
    <choices-outline>
        <line choice="default">
            <line choice="$IDENTIFIER"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="$IDENTIFIER" visible="false">
        <pkg-ref id="$IDENTIFIER"/>
    </choice>
    <pkg-ref id="$IDENTIFIER" version="$version" onConclusion="none">sentinelgo.pkg</pkg-ref>
</installer-gui-script>
EOF
productbuild --distribution "$work/Distribution" --package-path "$work" "$work/unsigned.pkg"

# ── Sign, notarize, staple ───────────────────────────────────────────────────
if [[ -z "${MACOS_INSTALLER_P12:-}" ]]; then
    cp "$work/unsigned.pkg" "$out"
    echo "::warning::MACOS_INSTALLER_P12 is not set: $out is unsigned. MDM can't install it, so it is left out of sentinelgo-installers.json."
    pkgutil --check-signature "$out" || true
    emit_signed false
    exit 0
fi
: "${MACOS_INSTALLER_P12_PASSWORD:?MACOS_INSTALLER_P12_PASSWORD is not set}"

keychain_password="$(openssl rand -hex 24)"
printf '%s' "$MACOS_INSTALLER_P12" | base64 --decode > "$work/identity.p12"
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$work/identity.p12" -k "$keychain" -P "$MACOS_INSTALLER_P12_PASSWORD" \
    -T /usr/bin/productsign -f pkcs12 >/dev/null
rm -f "$work/identity.p12"
security set-key-partition-list -S apple-tool:,apple: -s -k "$keychain_password" "$keychain" >/dev/null
existing="$(security list-keychains -d user | tr -d '"' | xargs)"
# shellcheck disable=SC2086 # the existing keychains are separate arguments
security list-keychains -d user -s "$keychain" $existing

# productsign takes the certificate's common name. The keychain holds one.
identity="$(security find-certificate -a -c "Developer ID Installer: " -Z "$keychain" 2>/dev/null |
    awk -F'"' '/"labl"<blob>=/{print $4; exit}')"
if [[ -z "$identity" ]]; then
    echo "macos-pkg: no \"Developer ID Installer\" certificate in MACOS_INSTALLER_P12" >&2
    exit 1
fi
echo "Signing the package with $identity"
productsign --sign "$identity" --keychain "$keychain" --timestamp "$work/unsigned.pkg" "$out"
pkgutil --check-signature "$out"

if [[ -z "${APPLE_NOTARY_KEY_P8:-}" ]]; then
    echo "::warning::APPLE_NOTARY_KEY_P8 is not set: $out is signed but not notarized."
    emit_signed true
    exit 0
fi
: "${APPLE_NOTARY_KEY_ID:?APPLE_NOTARY_KEY_ID is not set}"
: "${APPLE_NOTARY_ISSUER_ID:?APPLE_NOTARY_ISSUER_ID is not set}"
umask 077
key="$work/AuthKey_${APPLE_NOTARY_KEY_ID}.p8"
printf '%s\n' "$APPLE_NOTARY_KEY_P8" > "$key"
auth=(--key "$key" --key-id "$APPLE_NOTARY_KEY_ID" --issuer "$APPLE_NOTARY_ISSUER_ID")

result="$work/result.json"
# As in macos-notarize.sh: the status in the output tells a rejection from
# Apple being unreachable.
xcrun notarytool submit "$out" "${auth[@]}" --wait --timeout 30m --output-format json > "$result" || true
status="$(plutil -extract status raw -o - "$result" 2>/dev/null || true)"
id="$(plutil -extract id raw -o - "$result" 2>/dev/null || true)"
echo "Notarization submission ${id:-?}: ${status:-no result}"
case "$status" in
    Accepted)
        # Stapling changes the package's bytes, so it happens before the
        # release signs and checksums it.
        xcrun stapler staple "$out"
        xcrun stapler validate "$out"
        ;;
    Invalid | Rejected)
        echo "macos-pkg: Apple rejected the package. Log:" >&2
        xcrun notarytool log "$id" "${auth[@]}" >&2 || true
        exit 1
        ;;
    *)
        cat "$result" >&2 || true
        echo "::warning::Notarization of the package didn't finish (${status:-no response from Apple}, submission ${id:-none}). It is signed but not notarized or stapled."
        ;;
esac
emit_signed true
