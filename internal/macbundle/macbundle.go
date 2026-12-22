// Package macbundle knows where the macOS agent is installed (#693).
//
// The full macOS build runs from a signed app bundle,
// /opt/sentinelgo/SentinelGo.app, because the Endpoint Security entitlement
// is restricted: macOS only honours it for a program whose bundle embeds the
// provisioning profile (Contents/embedded.provisionprofile). The read-only
// build, and Macs not yet moved by the new pkg, keep the bare binary at
// /opt/sentinelgo/sentinelgo. Everything that names the agent's path asks
// here, so both layouts work.
//
// The bundle's frame (Info.plist, the profile, _CodeSignature) is fixed;
// self-updates replace only Contents/MacOS/sentinelgo with a binary that CI
// signed inside an identical frame, so the bundle's signature still holds.
package macbundle

import (
	"os"
	"path/filepath"
	"strings"
)

// Install locations. Paths are macOS paths, so this package uses
// slash-separated path handling on every OS.
const (
	// Dir is the agent's folder on Linux and macOS.
	Dir = "/opt/sentinelgo"
	// LegacyBinary is the bare binary: Linux, the read-only macOS build,
	// and Macs installed before the bundle.
	LegacyBinary = Dir + "/sentinelgo"
	// BundlePath is the full macOS build's app bundle.
	BundlePath = Dir + "/SentinelGo.app"
	// BundleBinary is the executable inside it, which launchd runs.
	BundleBinary = BundlePath + "/Contents/MacOS/sentinelgo"
	// ProfilePath is the provisioning profile that carries the Endpoint
	// Security entitlement.
	ProfilePath = BundlePath + "/Contents/embedded.provisionprofile"
)

// Layouts, as reported in the inventory (mdm.agent.code_signature.layout).
const (
	LayoutBundle = "bundle"
	LayoutBare   = "bare"
)

// Of returns the app bundle an executable runs from (/x/SentinelGo.app for
// /x/SentinelGo.app/Contents/MacOS/sentinelgo) and true, or "" and false
// when it isn't in a bundle.
func Of(exe string) (string, bool) {
	macOS := filepath.Dir(exe)
	contents := filepath.Dir(macOS)
	bundle := filepath.Dir(contents)
	name := filepath.Base(bundle)
	if filepath.Base(macOS) == "MacOS" && filepath.Base(contents) == "Contents" &&
		strings.HasSuffix(name, ".app") && len(name) > len(".app") {
		return bundle, true
	}
	return "", false
}

// Layout is LayoutBundle for an executable inside an app bundle, else
// LayoutBare.
func Layout(exe string) string {
	if _, ok := Of(exe); ok {
		return LayoutBundle
	}
	return LayoutBare
}

// statFn is os.Stat; a var for tests.
var statFn = os.Stat

// InstalledBinary is the agent binary the installers put on this Mac: the
// bundle's when the bundle is installed, else the bare binary. Off macOS
// there is no bundle, so it is the bare binary.
func InstalledBinary() string {
	if fi, err := statFn(BundleBinary); err == nil && fi.Mode().IsRegular() {
		return BundleBinary
	}
	return LegacyBinary
}
