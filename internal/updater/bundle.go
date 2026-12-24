package updater

import (
	"context"
	"errors"
	"fmt"
	"log"
	"runtime"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/config"
	"sentinelgo/internal/macbundle"
	"sentinelgo/internal/sanitize"
)

// packageApp is the package a Mac running the full build from
// SentinelGo.app asks the release RPC for (#693): the binary CI signed
// inside the bundle's frame, with the Endpoint Security entitlement.
// Everyone else gets the bare binary ("bare"), as before.
const packageApp = "app"

// Seams for tests.
var (
	updaterGOOS      = runtime.GOOS
	verifyWithBinary = macbundle.VerifyWithBinary
)

// runningBundle returns the app bundle this agent runs from and true when
// the update should keep it entitled: the full build on macOS, running from
// its bundle. The read-only build never runs from one.
func runningBundle() (string, bool) {
	if updaterGOOS != "darwin" || buildflavor.Flavor != buildflavor.FlavorFull {
		return "", false
	}
	exe, err := executablePath()
	if err != nil {
		return "", false
	}
	return macbundle.Of(exe)
}

// releasePackage is the package to ask the release RPC for: packageApp from
// the bundle, else "" (the bare binary, as before).
func releasePackage() string {
	if _, ok := runningBundle(); ok {
		return packageApp
	}
	return ""
}

// fitBundle makes sure the downloaded binary at newPath keeps the running
// bundle working (#693). Off the bundle it changes nothing. A bundle-signed
// binary (packageApp) must fit the installed frame (Info.plist, profile):
// one that doesn't (a frame from an older profile, say) is swapped for the
// same version's bare binary, so updates never stop; Endpoint Security then
// reports unavailable until a new pkg refreshes the frame. A bare binary,
// from a server that doesn't serve the bundle's yet, goes in as it is, with
// the same result. It returns the release and file to install.
func fitBundle(ctx context.Context, cfg *config.Config, latest *LatestRelease, newPath string) (*LatestRelease, string, error) {
	bundle, ok := runningBundle()
	if !ok {
		return latest, newPath, nil
	}
	if latest.Package != packageApp {
		log.Printf("Updater: the server sent the bare binary for %s; Endpoint Security stays off until it sends the bundle's",
			sanitize.ForLog(latest.Version))
		return latest, newPath, nil
	}
	err := verifyWithBinary(ctx, bundle, newPath)
	switch {
	case err == nil:
		return latest, newPath, nil
	case !errors.Is(err, macbundle.ErrInvalid):
		// The check couldn't run: try again later rather than give up the
		// entitlement for a bare binary.
		_ = removeFile(newPath)
		return nil, "", fmt.Errorf("checking the bundle-signed binary: %w", err)
	}
	log.Printf("Updater: the bundle-signed %s doesn't fit this bundle (%s); installing its bare binary instead",
		sanitize.ForLog(latest.Version), sanitize.ForLog(err.Error()))
	_ = removeFile(newPath)

	bare, err := fetchLatestRelease(ctx, cfg, "")
	switch {
	case err != nil:
		return nil, "", fmt.Errorf("fetching the bare binary: %w", err)
	case bare == nil || bare.Version != latest.Version || bare.SHA256 == "":
		return nil, "", errors.New("the server has no bare binary for this release; trying again later")
	}
	p, sum, err := downloadAndVerify(ctx, cfg, bare.AssetPath, bare.SHA256, bare.AssetPath+".sig")
	if err != nil {
		return nil, "", fmt.Errorf("downloading the bare binary: %w", err)
	}
	if sum != bare.SHA256 {
		_ = removeFile(p)
		return nil, "", fmt.Errorf("bare binary checksum mismatch: expected %s, got %s", bare.SHA256, sum)
	}
	return bare, p, nil
}
