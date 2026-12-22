package mdm

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"sentinelgo/internal/macbundle"
	"sentinelgo/internal/osinfo/shared"
)

// Test seams.
var (
	runCommand       = shared.RunCommand
	runCommandOutput = shared.RunCommandOutput
	now              = time.Now
	openFile         = func(name string) (*os.File, error) { return os.Open(name) } // #nosec G304 -- fixed system path
	codeSignature    = func() *shared.AgentCodeSignature { return selfSignature() }
	installStatus    = cachedBundleStatus
)

// tccDB is the system TCC database. Opening it needs Full Disk Access, even
// as root, so it shows whether the agent has been granted it.
const tccDB = "/Library/Application Support/com.apple.TCC/TCC.db"

// adeRefresh is how long a `profiles show -type enrollment` result is reused.
// The command asks Apple's servers, so it isn't run on every inventory.
const adeRefresh = 24 * time.Hour

// bundleRefresh is how long a bundle check is reused. It runs codesign over
// the whole bundle, and the result only changes when a pkg reinstalls it.
const bundleRefresh = 6 * time.Hour

var bundleCache struct {
	mu sync.Mutex
	at time.Time
	st bundleStatus
}

// cachedBundleStatus is the agent's bundleStatus, checked at most once per
// bundleRefresh; an incomplete result (a check that couldn't run) is
// retried on the next inventory.
func cachedBundleStatus() bundleStatus {
	bundleCache.mu.Lock()
	defer bundleCache.mu.Unlock()
	if !bundleCache.at.IsZero() && now().Sub(bundleCache.at) < bundleRefresh {
		return bundleCache.st
	}
	exe, err := os.Executable()
	if err != nil {
		return bundleStatus{}
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	ctx := context.Background()
	st := readBundleStatus(exe,
		func(bundle string) error { return macbundle.Verify(ctx, bundle) },
		func(bundle string) (time.Time, error) {
			return macbundle.ProfileExpiry(ctx, filepath.Join(bundle, "Contents", "embedded.provisionprofile"))
		})
	if st.layout == macbundle.LayoutBare || (st.valid != nil && st.expires != nil) {
		bundleCache.at, bundleCache.st = now(), st
	}
	return st
}

var adeCache struct {
	mu  sync.Mutex
	at  time.Time
	cfg adeConfig
}

func collect(ourHost string) *shared.MDMInfo {
	statusOut, _ := runCommand("profiles", "status", "-type", "enrollment")
	st := parseEnrollmentStatus(statusOut)

	var ade adeConfig
	if !st.enrolled || !st.viaDEP { // an ADE-enrolled Mac is assigned by definition
		ade = cachedADEConfig()
	}

	bootstrapOut, _ := runCommand("profiles", "status", "-type", "bootstraptoken")
	hwOut, _ := runCommand("system_profiler", "SPHardwareDataType", "-json")
	info := buildMacInfo(st, ade, parseBootstrapToken(bootstrapOut), parseHardwareIdentity(hwOut), ourHost, now())

	// Computer-level configuration profiles: which settings MDM enforces.
	if xml, err := runCommand("profiles", "-C", "-o", "stdout-xml"); err == nil {
		info.ProfilePayloadTypes = parsePayloadTypes(xml)
		info.ManagedSettings = managedSettings(info.ProfilePayloadTypes)
	}
	info.Grants.FullDiskAccess = fullDiskAccess()
	// The agent's own code signature (#339), for the server's Full Disk
	// Access grant. Full Disk Access is checked on every inventory, so a
	// grant or revocation shows up without a restart.
	// How it's installed (#693): only the bundle can hold the Endpoint
	// Security entitlement.
	inst := installStatus()
	info.Agent = &shared.MDMAgent{
		CodeSignature:  codeSignature(),
		FullDiskAccess: fdaState(info.Grants.FullDiskAccess),
		Layout:         inst.layout,
		BundleValid:    inst.valid,
		ProfileExpires: inst.expires,
	}
	return info
}

// fullDiskAccess reports whether the agent can open the TCC database: true
// with Full Disk Access, false without it, nil when it can't tell.
func fullDiskAccess() *bool {
	f, err := openFile(tccDB)
	switch {
	case err == nil:
		_ = f.Close()
		return boolPtr(true)
	case errors.Is(err, fs.ErrPermission):
		return boolPtr(false)
	default:
		return nil
	}
}

// cachedADEConfig returns the ADE assignment, asking Apple at most once per
// adeRefresh. A result that couldn't be determined isn't cached, so the next
// inventory tries again.
func cachedADEConfig() adeConfig {
	adeCache.mu.Lock()
	defer adeCache.mu.Unlock()
	if !adeCache.at.IsZero() && now().Sub(adeCache.at) < adeRefresh {
		return adeCache.cfg
	}
	// Non-zero exit for "not DEP enabled", so read combined output.
	out, _, err := runCommandOutput("profiles", "show", "-type", "enrollment")
	if err != nil {
		return adeConfig{}
	}
	cfg := parseADEConfig(out)
	if cfg.assigned != nil {
		adeCache.at, adeCache.cfg = now(), cfg
	}
	return cfg
}
