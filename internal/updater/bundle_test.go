package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"sentinelgo/internal/buildflavor"
	"sentinelgo/internal/config"
	"sentinelgo/internal/macbundle"
)

// bundleFixture is a Mac running the full build from SentinelGo.app, a
// release with a bare and a bundle-signed binary, and a fake Supabase.
type bundleFixture struct {
	self      string
	bare, app []byte

	mu        sync.Mutex
	packages  []string // p_package of each RPC call ("" when absent)
	oldServer bool     // the RPC doesn't take p_package (404)
	noApp     bool     // the release has no bundle-signed binary
	restarted []string
}

const (
	bareAsset = "v99.9.9/sentinelgo-darwin-arm64"
	appAsset  = bareAsset + "-app"
)

func newBundleFixture(t *testing.T) (*bundleFixture, *config.Config) {
	t.Helper()
	if buildflavor.Flavor != buildflavor.FlavorFull {
		t.Skip("only the full build runs from the bundle")
	}
	f := &bundleFixture{bare: []byte("bare v99.9.9"), app: []byte("bundle-signed v99.9.9")}
	macOS := filepath.Join(t.TempDir(), "SentinelGo.app", "Contents", "MacOS")
	if err := os.MkdirAll(macOS, 0o755); err != nil {
		t.Fatal(err)
	}
	f.self = filepath.Join(macOS, "sentinelgo")
	// #nosec G306 - test fixture standing in for an executable
	if err := os.WriteFile(f.self, []byte("old v1.0.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	setExecutablePath(t, func() (string, error) { return f.self, nil })

	prevOS, prevVerify, prevVersion, prevKey := updaterGOOS, verifyWithBinary, config.Version, PublicKey
	prevRestart, prevSpawn := restartFn, spawnWatchdogFn
	updaterGOOS, config.Version = "darwin", "v1.0.0"
	pub, priv := newTestKeypair(t)
	PublicKey = pub
	restartFn = func(p string) error { f.restarted = append(f.restarted, p); return nil }
	spawnWatchdogFn = func(*Marker, string) error { return nil }
	t.Cleanup(func() {
		updaterGOOS, verifyWithBinary, config.Version, PublicKey = prevOS, prevVerify, prevVersion, prevKey
		restartFn, spawnWatchdogFn = prevRestart, prevSpawn
	})
	resetHealthState(t)

	row := func(asset string, data []byte, pkg string) LatestRelease {
		sum := sha256.Sum256(data)
		return LatestRelease{Version: "v99.9.9", AssetPath: asset, AssetName: assetFor(buildflavor.Flavor),
			SHA256: hex.EncodeToString(sum[:]), Package: pkg}
	}
	sig := func(data []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case rpcPath:
			var params map[string]any
			_ = json.NewDecoder(r.Body).Decode(&params)
			pkg, _ := params["p_package"].(string)
			f.mu.Lock()
			f.packages = append(f.packages, pkg)
			oldServer, noApp := f.oldServer, f.noApp
			f.mu.Unlock()
			if pkg != "" && oldServer {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"code":"PGRST202","message":"Could not find the function"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			r := row(bareAsset, f.bare, "bare")
			if pkg == packageApp && !noApp {
				r = row(appAsset, f.app, packageApp)
			}
			_ = json.NewEncoder(w).Encode([]LatestRelease{r})
		case "/storage/v1/object/agent-releases/" + bareAsset:
			_, _ = w.Write(f.bare)
		case "/storage/v1/object/agent-releases/" + bareAsset + ".sig":
			_, _ = w.Write(sig(f.bare))
		case "/storage/v1/object/agent-releases/" + appAsset:
			_, _ = w.Write(f.app)
		case "/storage/v1/object/agent-releases/" + appAsset + ".sig":
			_, _ = w.Write(sig(f.app))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Config{SupabaseURL: srv.URL, SupabaseKey: "k", Path: filepath.Join(t.TempDir(), "config.json")}
	cfg.SetTokens("jwt", "")
	return f, cfg
}

// installed is the binary the update put in place: the bundle's executable,
// or on Windows (where the swap waits for the restart script) the staged one.
func (f *bundleFixture) installed(t *testing.T) []byte {
	t.Helper()
	if runtime.GOOS == "windows" {
		if len(f.restarted) != 1 {
			t.Fatalf("restarted %v", f.restarted)
		}
		return mustReadFile(t, f.restarted[0])
	}
	return mustReadFile(t, f.self)
}

// From the bundle, the agent asks for the bundle-signed binary and installs
// it once it fits the bundle's frame.
func TestBundleUpdate_InstallsBundleSigned(t *testing.T) {
	f, cfg := newBundleFixture(t)
	var checked []string
	verifyWithBinary = func(_ context.Context, bundle, bin string) error {
		checked = append(checked, bundle, string(mustReadFile(t, bin)))
		return nil
	}
	if err := CheckAndApply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if got := f.installed(t); !bytes.Equal(got, f.app) {
		t.Errorf("installed %q, want the bundle-signed binary", got)
	}
	if len(f.packages) != 1 || f.packages[0] != packageApp {
		t.Errorf("RPC packages %q, want [app]", f.packages)
	}
	if len(checked) != 2 || checked[0] != filepath.Dir(filepath.Dir(filepath.Dir(f.self))) || checked[1] != string(f.app) {
		t.Errorf("checked %q", checked)
	}
}

// A bundle-signed binary that doesn't fit the frame is replaced by the same
// version's bare binary: updates never stop.
func TestBundleUpdate_MisfitFallsBackToBare(t *testing.T) {
	f, cfg := newBundleFixture(t)
	verifyWithBinary = func(context.Context, string, string) error {
		return fmt.Errorf("%w: a sealed resource is missing", macbundle.ErrInvalid)
	}
	if err := CheckAndApply(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if got := f.installed(t); !bytes.Equal(got, f.bare) {
		t.Errorf("installed %q, want the bare binary", got)
	}
	if len(f.packages) != 2 || f.packages[0] != packageApp || f.packages[1] != "" {
		t.Errorf("RPC packages %q, want [app, bare]", f.packages)
	}
}

// A check that couldn't run (codesign failed to start) says nothing about
// the binary: the update waits for the next check instead of giving up the
// entitlement for the bare binary, and nothing is installed.
func TestBundleUpdate_CheckFailureRetriesLater(t *testing.T) {
	f, cfg := newBundleFixture(t)
	verifyWithBinary = func(context.Context, string, string) error { return errors.New("codesign: no such file") }
	if err := CheckAndApply(t.Context(), cfg); err == nil {
		t.Fatal("CheckAndApply succeeded without checking the binary")
	}
	if got := mustReadFile(t, f.self); string(got) != "old v1.0.0" || len(f.restarted) != 0 {
		t.Errorf("installed %q, restarted %v", got, f.restarted)
	}
	if len(f.packages) != 1 {
		t.Errorf("RPC packages %q, want only the app request", f.packages)
	}
	left, _ := os.ReadDir(filepath.Dir(f.self))
	if len(left) != 1 {
		t.Errorf("left next to the binary: %v", left)
	}
}

// A server whose RPC doesn't take p_package yet (404) is asked again without
// it, and a release without the bundle's binary sends the bare one: either
// way the bare binary goes in, unchecked.
func TestBundleUpdate_ServerWithoutBundleBinary(t *testing.T) {
	for name, set := range map[string]func(*bundleFixture){
		"old server":       func(f *bundleFixture) { f.oldServer = true },
		"no bundle binary": func(f *bundleFixture) { f.noApp = true },
	} {
		t.Run(name, func(t *testing.T) {
			f, cfg := newBundleFixture(t)
			set(f)
			verifyWithBinary = func(context.Context, string, string) error {
				t.Error("checked a bare binary against the frame")
				return nil
			}
			if err := CheckAndApply(t.Context(), cfg); err != nil {
				t.Fatal(err)
			}
			if got := f.installed(t); !bytes.Equal(got, f.bare) {
				t.Errorf("installed %q, want the bare binary", got)
			}
		})
	}
}

// Only the full build on macOS, running from a bundle, asks for it.
func TestReleasePackage(t *testing.T) {
	prevOS := updaterGOOS
	t.Cleanup(func() { updaterGOOS = prevOS })
	inBundle := "/opt/sentinelgo/SentinelGo.app/Contents/MacOS/sentinelgo"
	for _, tc := range []struct {
		goos, exe string
		want      string
	}{
		{"darwin", inBundle, packageApp},
		{"darwin", "/opt/sentinelgo/sentinelgo", ""},
		{"linux", inBundle, ""},
	} {
		updaterGOOS = tc.goos
		setExecutablePath(t, func() (string, error) { return tc.exe, nil })
		want := tc.want
		if buildflavor.Flavor != buildflavor.FlavorFull {
			want = ""
		}
		if got := releasePackage(); got != want {
			t.Errorf("%s %s: releasePackage() = %q, want %q", tc.goos, tc.exe, got, want)
		}
	}
	updaterGOOS = "darwin"
	setExecutablePath(t, func() (string, error) { return "", errors.New("no exe") })
	if got := releasePackage(); got != "" {
		t.Errorf("unknown executable: %q", got)
	}
}
