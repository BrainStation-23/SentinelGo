// Package macsign prepares the macOS agent binary to be started by launchd.
//
// Release builds may carry a certificate signature from CI (#352): an
// internal-CA identity today, Developer ID later. MDM profiles (Full Disk
// Access, notifications) pin the agent by that signature, so it must survive
// installs and self-updates. Builds without one (no signing certificate
// configured in CI, or a local build) are signed ad-hoc on the machine as
// before, so launchd and Gatekeeper accept them.
package macsign

import (
	"os/exec"
	"strings"

	"sentinelgo/internal/binpath"
	"sentinelgo/internal/macbundle"
)

// run runs a macOS tool and returns its combined output; a var for tests.
var run = func(name string, args ...string) ([]byte, error) {
	// #nosec G204 - binpath.Resolve returns a fixed, verified absolute path or the literal name; not attacker input
	return exec.Command(binpath.Resolve(name), args...).CombinedOutput()
}

// PrepareBinary removes the download quarantine flag from path, signs it
// ad-hoc unless it already has a valid certificate signature, and registers
// it with Gatekeeper. Every step is best effort, as before: a failure leaves
// the binary as it was. It reports whether the certificate signature was
// kept.
//
// A binary inside an app bundle (the full build's SentinelGo.app, #693) is
// never re-signed: an ad-hoc signature would strip the Endpoint Security
// entitlement and break the bundle's seal. Only the quarantine flag is
// removed, from the whole bundle, and the bundle is registered.
func PrepareBinary(path string) (keptCertSignature bool) {
	if bundle, ok := macbundle.Of(path); ok {
		_, _ = run("xattr", "-dr", "com.apple.quarantine", bundle)
		_, _ = run("spctl", "--add", bundle)
		return certSigned(bundle)
	}
	_, _ = run("xattr", "-d", "com.apple.quarantine", path)
	keptCertSignature = certSigned(path)
	if !keptCertSignature {
		// An ad-hoc re-sign replaces any signature, so it only runs on
		// binaries that have none worth keeping.
		_, _ = run("codesign", "--force", "--sign", "-", path)
	}
	_, _ = run("spctl", "--add", path)
	return keptCertSignature
}

// certSigned reports whether path has a certificate signature that still
// verifies. A signature broken by a modified file is not kept: re-signing
// ad-hoc is what lets it start, as it did before release signing.
func certSigned(path string) bool {
	// codesign -d writes the signature details to stderr.
	out, _ := run("codesign", "-dv", "--verbose=2", path)
	if !hasAuthority(string(out)) {
		return false
	}
	_, err := run("codesign", "--verify", "--strict", path)
	return err == nil
}

// hasAuthority reports whether `codesign -dv --verbose=2` output names a
// signing certificate. Ad-hoc and linker signatures (the Go linker signs
// darwin/arm64 builds) have no Authority= line; unsigned files have no
// signature at all.
func hasAuthority(codesignOutput string) bool {
	for _, line := range strings.Split(codesignOutput, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Authority=") {
			return true
		}
	}
	return false
}
