#!/usr/bin/env bash
# Builds the full macOS build's app bundle, SentinelGo.app, and the
# bundle-signed binaries that self-updates drop into it (#693).
#
# Usage (macOS only):
#   MACOS_CODESIGN_P12=<base64 .p12> MACOS_CODESIGN_P12_PASSWORD=<password> \
#   MACOS_PROVISIONING_PROFILE=<base64 .provisionprofile> \
#     scripts/macos-app.sh dist/sentinelgo-darwin-amd64 dist/sentinelgo-darwin-arm64 build/app
#
#   scripts/macos-app.sh --adhoc build/darwin/sentinelgo-darwin-amd64 \
#     build/darwin/sentinelgo-darwin-arm64 build/app
#
# Why a bundle: Endpoint Security is a restricted entitlement. macOS honours
# it only for a program whose bundle embeds a provisioning profile that grants
# it (Contents/embedded.provisionprofile); a bare binary signed with it is
# killed at launch.
#
# The frame: everything in the bundle except Contents/MacOS/sentinelgo
# (Info.plist from scripts/macos/Info.plist, the profile, and the
# _CodeSignature/CodeResources that seals them) is the same in every release.
# Each release signs its binary inside that frame, so a Mac's installed bundle
# accepts the next release's binary as is: the updater swaps only the
# executable (internal/updater, internal/macbundle). The frame changes only
# when the profile is renewed or Info.plist is edited, and then only a new pkg
# brings it to the Macs; until then the updater falls back to the bare binary.
#
# Writes:
#   <binary>-app for each input (sentinelgo-darwin-amd64-app, ...-arm64-app):
#       the binary signed inside the frame, which the release publishes;
#   <out dir>/SentinelGo.app: the bundle with the universal binary (lipo of
#       the two -app binaries; each slice keeps its signature), which
#       scripts/macos-pkg.sh installs.
#
# Checks, before anything is published:
#   - the profile is for team MG2L3YQ533 and App ID
#     com.brainstation-23.sentinelgo, grants Endpoint Security, runs on any Mac,
#     lists the signing certificate, and hasn't expired (a warning under 60
#     days);
#   - each bundle verifies strictly and carries the entitlement;
#   - the two frames, signed separately, are byte for byte the same, and one
#     arch's binary verifies in the other's frame: the swap model;
#   - the bundle's binary starts (`-version`), so macOS accepts the profile,
#     and is the full build.
#
# --adhoc (CI on pull requests, no secrets): signs ad-hoc, without the
# entitlement or a profile, which an ad-hoc signature can't carry. It tests
# the layout, the swap model and the pkg, not Endpoint Security.
#
# Without MACOS_PROVISIONING_PROFILE (and without --adhoc) nothing is built:
# the release ships the bare binaries and the pkg installs the bare layout, as
# before.
#
# Prints built=true|false, and writes it to $GITHUB_OUTPUT when that is set.
set -euo pipefail

TEAM_ID="MG2L3YQ533"
BUNDLE_ID="com.brainstation-23.sentinelgo"
PROFILE_WARN_DAYS=60

here="$(cd "$(dirname "$0")" && pwd)"
info_plist="$here/macos/Info.plist"
entitlements="$here/macos/sentinelgo.entitlements"

emit_built() {
    echo "built=$1"
    if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
        echo "built=$1" >> "$GITHUB_OUTPUT"
    fi
}

adhoc=false
if [[ "${1:-}" == "--adhoc" ]]; then
    adhoc=true
    shift
fi
if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "macos-app: needs macOS (codesign, lipo, security)" >&2
    exit 1
fi
if [[ $# -ne 3 ]]; then
    echo "usage: $0 [--adhoc] <darwin-amd64> <darwin-arm64> <out dir>" >&2
    exit 2
fi
amd64="$1" arm64="$2" out="$3"

if ! $adhoc && [[ -z "${MACOS_PROVISIONING_PROFILE:-}" ]]; then
    echo "::warning::MACOS_PROVISIONING_PROFILE is not set: no app bundle. The release ships the bare macOS binaries and the pkg installs the bare layout."
    emit_built false
    exit 0
fi

[[ "$(lipo -archs "$amd64")" == "x86_64" ]] || { echo "macos-app: $amd64 isn't an x86_64 binary" >&2; exit 1; }
[[ "$(lipo -archs "$arm64")" == "arm64" ]] || { echo "macos-app: $arm64 isn't an arm64 binary" >&2; exit 1; }
plutil -lint "$info_plist" "$entitlements"
[[ "$(plutil -extract CFBundleIdentifier raw -o - "$info_plist")" == "$BUNDLE_ID" ]]
[[ "$(plutil -extract CFBundleExecutable raw -o - "$info_plist")" == "sentinelgo" ]]

work="$(mktemp -d)"
signing_keychain=""
cleanup() {
    if [[ -n "$signing_keychain" ]]; then
        security delete-keychain "$signing_keychain" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# ── The profile ──────────────────────────────────────────────────────────────
profile=""
if ! $adhoc; then
    # shellcheck source=scripts/macos/keychain.sh
    source "$here/macos/keychain.sh"
    import_signing_identity "$work"
    if [[ "$signing_identity_line" != *'"Developer ID Application: '* ]]; then
        echo "macos-app: the bundle needs a Developer ID Application identity; MACOS_CODESIGN_P12 holds $signing_identity_line" >&2
        exit 1
    fi
    echo "Signing with identity $signing_identity_line"

    profile="$work/embedded.provisionprofile"
    printf '%s' "$MACOS_PROVISIONING_PROFILE" | base64 --decode > "$profile"
    decoded="$work/profile.plist"
    security cms -D -i "$profile" > "$decoded"
    pb() { /usr/libexec/PlistBuddy -c "Print :$1" "$decoded" 2>/dev/null || true; }

    fail_profile() {
        echo "macos-app: MACOS_PROVISIONING_PROFILE: $1" >&2
        exit 1
    }
    [[ "$(pb TeamIdentifier:0)" == "$TEAM_ID" ]] || fail_profile "team is '$(pb TeamIdentifier:0)', not $TEAM_ID"
    want_app_id="$(/usr/libexec/PlistBuddy -c 'Print :com.apple.application-identifier' "$entitlements")"
    [[ "$want_app_id" == "$TEAM_ID.$BUNDLE_ID" ]] || fail_profile "scripts/macos/sentinelgo.entitlements names $want_app_id"
    got_app_id="$(pb Entitlements:com.apple.application-identifier)"
    [[ "$got_app_id" == "$want_app_id" ]] || fail_profile "App ID is '$got_app_id', not $want_app_id"
    [[ "$(pb Entitlements:com.apple.developer.team-identifier)" == "$TEAM_ID" ]] || fail_profile "it doesn't carry the team identifier entitlement"
    [[ "$(pb Entitlements:com.apple.developer.endpoint-security.client)" == "true" ]] ||
        fail_profile "it doesn't grant com.apple.developer.endpoint-security.client (enable Endpoint Security on the App ID, then make the profile again)"
    [[ "$(pb ProvisionsAllDevices)" == "true" ]] || fail_profile "it isn't a Developer ID profile (ProvisionsAllDevices isn't true)"

    # The certificate that signs must be one the profile lists, or macOS
    # rejects the profile and kills the daemon at launch.
    listed=false
    i=0
    while cert="$(plutil -extract "DeveloperCertificates.$i" raw -o - "$decoded" 2>/dev/null)"; do
        sha1="$(printf '%s' "$cert" | base64 --decode | shasum -a 1 | awk '{print toupper($1)}')"
        if [[ "$sha1" == "$signing_identity" ]]; then
            listed=true
        fi
        i=$((i + 1))
    done
    ((i > 0)) || fail_profile "no DeveloperCertificates could be read from it"
    $listed || fail_profile "it doesn't list the certificate in MACOS_CODESIGN_P12 ($signing_identity); make the profile with that certificate"

    expires="$(plutil -extract ExpirationDate raw -o - "$decoded")"
    expires_at="$(date -j -u -f '%Y-%m-%dT%H:%M:%SZ' "$expires" +%s)"
    days=$(((expires_at - $(date -u +%s)) / 86400))
    if ((days < 0)); then
        fail_profile "it expired on $expires"
    elif ((days < PROFILE_WARN_DAYS)); then
        echo "::warning::The provisioning profile expires on $expires ($days days). Renew it, update MACOS_PROVISIONING_PROFILE and roll out a new pkg before then, or Endpoint Security stops on every Mac."
    fi
    echo "Provisioning profile '$(pb Name)' ($(pb UUID)): team $TEAM_ID, App ID $got_app_id, Endpoint Security, expires $expires"
fi

# ── Frames, one per arch ─────────────────────────────────────────────────────
make_frame() {
    local bundle="$1"
    mkdir -p "$bundle/Contents/MacOS"
    cp "$info_plist" "$bundle/Contents/Info.plist"
    chmod 644 "$bundle/Contents/Info.plist"
    if [[ -n "$profile" ]]; then
        cp "$profile" "$bundle/Contents/embedded.provisionprofile"
        chmod 644 "$bundle/Contents/embedded.provisionprofile"
    fi
}

sign_bundle() {
    local bundle="$1"
    if $adhoc; then
        codesign --force --sign - --options runtime "$bundle"
    else
        codesign --force --sign "$signing_identity" --keychain "$signing_keychain" \
            --options runtime --timestamp --entitlements "$entitlements" "$bundle"
    fi
}

check_bundle() {
    local bundle="$1" info ents
    codesign --verify --strict --deep --all-architectures --verbose=2 "$bundle"
    info="$(codesign -dv --verbose=2 "$bundle" 2>&1)"
    grep -E '^(Identifier|Authority|TeamIdentifier|Timestamp|CodeDirectory)=' <<<"$info" || true
    grep -qx "Identifier=$BUNDLE_ID" <<<"$info" || { echo "macos-app: $bundle isn't signed as $BUNDLE_ID" >&2; exit 1; }
    if ! $adhoc; then
        ents="$(codesign -d --entitlements - "$bundle" 2>&1)"
        grep -q 'com.apple.developer.endpoint-security.client' <<<"$ents" ||
            { echo "macos-app: $bundle doesn't carry the Endpoint Security entitlement" >&2; exit 1; }
    fi
}

# (No associative arrays: macOS's own bash is 3.2.)
for arch in x86_64 arm64; do
    src="$amd64"
    [[ "$arch" == arm64 ]] && src="$arm64"
    frame="$work/$arch/SentinelGo.app"
    make_frame "$frame"
    cp "$src" "$frame/Contents/MacOS/sentinelgo"
    chmod 755 "$frame/Contents/MacOS/sentinelgo"
    sign_bundle "$frame"
    check_bundle "$frame"
done

# ── The swap model ───────────────────────────────────────────────────────────
# Two frames signed separately must match exactly: that is what lets a later
# release's binary fit the frame a Mac installed earlier.
for f in Contents/Info.plist Contents/_CodeSignature/CodeResources; do
    cmp "$work/x86_64/SentinelGo.app/$f" "$work/arm64/SentinelGo.app/$f" ||
        { echo "macos-app: $f differs between two signings of the frame" >&2; exit 1; }
done
if [[ -n "$profile" ]]; then
    cmp "$work/x86_64/SentinelGo.app/Contents/embedded.provisionprofile" \
        "$work/arm64/SentinelGo.app/Contents/embedded.provisionprofile"
fi
trial="$work/trial/SentinelGo.app"
mkdir -p "$(dirname "$trial")"
cp -R "$work/x86_64/SentinelGo.app" "$trial"
cp "$work/arm64/SentinelGo.app/Contents/MacOS/sentinelgo" "$trial/Contents/MacOS/sentinelgo"
codesign --verify --strict --deep --verbose=2 "$trial" ||
    { echo "macos-app: a binary signed in one frame doesn't verify in another" >&2; exit 1; }
echo "Swap model holds: a binary signed in one frame verifies in a separately signed frame."

cp "$work/x86_64/SentinelGo.app/Contents/MacOS/sentinelgo" "$amd64-app"
cp "$work/arm64/SentinelGo.app/Contents/MacOS/sentinelgo" "$arm64-app"
chmod 755 "$amd64-app" "$arm64-app"

# ── The universal bundle for the pkg ─────────────────────────────────────────
mkdir -p "$out"
rm -rf "$out/SentinelGo.app"
cp -R "$work/arm64/SentinelGo.app" "$out/SentinelGo.app"
lipo -create -output "$out/SentinelGo.app/Contents/MacOS/sentinelgo" "$amd64-app" "$arm64-app"
chmod 755 "$out/SentinelGo.app/Contents/MacOS/sentinelgo"
check_bundle "$out/SentinelGo.app"
# Starting it shows that macOS accepts the bundle: a profile it rejects gets
# the daemon killed before main. (Captured first: under pipefail,
# `cmd | grep -q` can fail on SIGPIPE.)
built="$("$out/SentinelGo.app/Contents/MacOS/sentinelgo" -version 2>&1)" ||
    { printf '%s\n' "$built" >&2; echo "macos-app: the bundle's binary doesn't start" >&2; exit 1; }
if ! grep -qx "Build flavor: full" <<<"$built"; then
    printf '%s\n' "$built" >&2
    echo "macos-app: the bundle holds only the full build" >&2
    exit 1
fi
echo "Built $out/SentinelGo.app, $amd64-app and $arm64-app"
emit_built true
