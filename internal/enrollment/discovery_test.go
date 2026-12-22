package enrollment

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"sentinelgo/internal/config"
)

// useDiscoveryClient points discovery at srv's TLS client.
func useDiscoveryClient(t *testing.T, srv *httptest.Server) {
	t.Helper()
	prev := discoveryClient
	c := srv.Client()
	c.CheckRedirect = newDiscoveryClient().CheckRedirect
	discoveryClient = c
	t.Cleanup(func() { discoveryClient = prev })
}

func discoveryServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	useDiscoveryClient(t, srv)
	return srv
}

func TestDiscover(t *testing.T) {
	srv := discoveryServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != DiscoveryPath || r.Method != http.MethodGet {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": 1, "supabase_url": "https://api.example.com/", "anon_key": "anon",
			"edge_function_url": "https://api.example.com/functions/v1", "console_url": "https://console.example.com",
		})
	})
	d, err := Discover(context.Background(), srv.URL+"/")
	if err != nil || d.ServerURL != "https://api.example.com" || d.AnonKey != "anon" || d.Attestation != nil {
		t.Errorf("Discover = %+v, %v", d, err)
	}
}

func TestDiscover_Refusals(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"404":      func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) },
		"not JSON": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>console</html>")) },
		"version 2": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"version":2,"supabase_url":"https://a.example.com","anon_key":"k"}`))
		},
		"http API": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"version":1,"supabase_url":"http://a.example.com","anon_key":"k"}`))
		},
		"no key": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"version":1,"supabase_url":"https://a.example.com"}`))
		},
		"http redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://console.example.com"+DiscoveryPath, http.StatusFound)
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			srv := discoveryServer(t, h)
			if d, err := Discover(context.Background(), srv.URL); err == nil {
				t.Errorf("accepted: %+v", d)
			}
		})
	}
	// An http console is refused before any request.
	for _, console := range []string{"http://console.example.com", "console.example.com", "https://user:pw@console.example.com", "https://console.example.com/?x=1"} {
		if _, err := Discover(context.Background(), console); err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("Discover(%q) = %v, want an https refusal", console, err)
		}
	}
}

// stubPlatform stands in for the platform's managed settings.
func stubPlatform(t *testing.T, src Source, err error) {
	t.Helper()
	prev := findPlatformSource
	findPlatformSource = func() (Source, error) { return src, err }
	t.Cleanup(func() { findPlatformSource = prev })
}

// Precedence: properties > managed settings > tag > file name (#612).
func TestFind_Precedence(t *testing.T) {
	prefs := Source{Token: "prefs", ServerURL: "https://api.example.com", AnonKey: "k", Via: ViaManagedPrefs}

	cfg := tempConfig(t)
	writeToken(t, cfg, map[string]string{"enrollment_token": "props", "server_url": "https://api.example.com", "anon_key": "k"})
	stubPlatform(t, prefs, nil)
	if src, err := Find(cfg); err != nil || src.Token != "props" || src.Via != ViaProperties {
		t.Errorf("properties vs prefs: %+v %v", src, err)
	}

	writeToken(t, cfg, map[string]string{"enrollment_token": "tagcode", "console_url": "https://console.example.com", "enrolled_via": ViaTag})
	if src, err := Find(cfg); err != nil || src.Token != "prefs" {
		t.Errorf("prefs vs tag: %+v %v", src, err)
	}
	stubPlatform(t, Source{}, ErrNoToken)
	if src, err := Find(cfg); err != nil || src.Token != "tagcode" || src.Via != ViaTag || src.ConsoleURL != "https://console.example.com" {
		t.Errorf("tag alone: %+v %v", src, err)
	}

	writeToken(t, cfg, map[string]string{"enrollment_token": "c", "console_url": "https://console.example.com", "enrolled_via": "carrier-pigeon"})
	if _, err := Find(cfg); err == nil {
		t.Error("unknown enrolled_via accepted")
	}
	writeToken(t, cfg, map[string]string{"enrollment_token": "c", "console_url": "http://console.example.com", "enrolled_via": ViaTag})
	if _, err := Find(cfg); err == nil {
		t.Error("http console accepted")
	}
}

// An installer's code never replaces a token saved from MSI properties.
func TestWriteInstallerSource(t *testing.T) {
	cfg := tempConfig(t)
	tag := Source{Token: "tagcode", ConsoleURL: "https://console.example.com", Via: ViaTag, Origin: "tag"}
	path, err := WriteInstallerSource(cfg, tag)
	if err != nil {
		t.Fatal(err)
	}
	src, err := readFile(path)
	if err != nil || src.Token != "tagcode" || src.Via != ViaTag {
		t.Errorf("saved %+v %v", src, err)
	}
	// A newer download (file name) replaces an older installer code...
	if _, err := WriteInstallerSource(cfg, Source{Token: "namecode", ConsoleURL: "https://console.example.com", Via: ViaFileName, Origin: "name"}); err != nil {
		t.Errorf("replacing an installer code: %v", err)
	}
	// ...but not properties.
	if _, err := WriteToken(cfg, "props", "https://api.example.com", "k", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteInstallerSource(cfg, tag); !errors.Is(err, ErrAdminSourceExists) {
		t.Errorf("over properties: %v", err)
	}
	if src, _ := readFile(path); src.Token != "props" {
		t.Errorf("properties token replaced: %+v", src)
	}
	if _, err := WriteInstallerSource(cfg, Source{Token: "x", ServerURL: "https://a.example.com", AnonKey: "k", Via: ViaProperties}); err == nil {
		t.Error("a non-installer source saved as one")
	}
}

// A code from a tag enrolls through the console's discovery document (with
// the console's broker attestation, #632) and records where it came from
// (#612).
func TestEnroll_FromConsole(t *testing.T) {
	b := newTestBroker(t)
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case DiscoveryPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "supabase_url": srv.URL + "/api", "anon_key": "anon",
				"attestation": b.attest(t, srv.URL), "intermediate": b.intermediate})
		case "/api/functions/v1/" + enrollFunction:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["token"] != "tagcode" || r.Header.Get("apikey") != "anon" {
				t.Errorf("enroll request %v apikey %q", body, r.Header.Get("apikey"))
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"agent_id": "a-1", "agent_secret": "s"})
		default:
			t.Errorf("unexpected %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	useDiscoveryClient(t, srv)
	prev := httpClient
	httpClient = srv.Client()
	t.Cleanup(func() { httpClient = prev })
	stubPlatform(t, Source{}, ErrNoToken)

	cfg := tempConfig(t)
	tokenFile := writeToken(t, cfg, map[string]string{"enrollment_token": "tagcode", "console_url": srv.URL, "enrolled_via": ViaTag})
	if err := Enroll(context.Background(), cfg, Identity{Serial: "S"}, connectYes); err != nil {
		t.Fatal(err)
	}
	saved, err := config.Load(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	if saved.SupabaseURL != srv.URL+"/api" || saved.SupabaseKey != "anon" || saved.AgentID != "a-1" ||
		saved.EnrolledVia != ViaTag || saved.ConsoleURL != srv.URL {
		t.Errorf("saved url %q key %q agent %q via %q console %q", saved.SupabaseURL, saved.SupabaseKey, saved.AgentID, saved.EnrolledVia, saved.ConsoleURL)
	}
	if _, err := os.Stat(tokenFile); !errors.Is(err, os.ErrNotExist) {
		t.Error("the used token file is still there")
	}
}

// A console that can't be reached is retried, not rejected for good.
func TestEnroll_ConsoleUnreachable(t *testing.T) {
	srv := discoveryServer(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	stubPlatform(t, Source{}, ErrNoToken)
	cfg := tempConfig(t)
	writeToken(t, cfg, map[string]string{"enrollment_token": "tagcode", "console_url": srv.URL, "enrolled_via": ViaFileName})
	err := Enroll(context.Background(), cfg, Identity{}, nil)
	if err == nil || errors.Is(err, ErrRejected) || errors.Is(err, ErrNoToken) {
		t.Errorf("Enroll = %v, want a retryable error", err)
	}
}

// The default port is dropped: the broker attests the origin without it
// (#623 review). Another port is kept.
func TestNormalizeConsoleURL_DefaultPort(t *testing.T) {
	for in, want := range map[string]string{
		"https://console.example.com:443/":     "https://console.example.com",
		"https://console.example.com:443/t/":   "https://console.example.com/t",
		"https://console.example.com:8443":     "https://console.example.com:8443",
		"https://[2001:db8::1]:443/":           "https://[2001:db8::1]",
		"https://console.example.com/tenants/": "https://console.example.com/tenants",
	} {
		got, err := normalizeConsoleURL(in)
		if err != nil || got != want {
			t.Errorf("normalizeConsoleURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

// A token file that can't be decrypted or parsed (the OS's key was reset,
// say) doesn't block the platform's managed settings (#623 review); with
// none, its error is what Find reports.
func TestFind_UnreadableTokenFileDoesNotBlockPlatform(t *testing.T) {
	prefs := Source{Token: "prefs", ServerURL: "https://api.example.com", AnonKey: "k", Via: ViaManagedPrefs}
	cfg := tempConfig(t)
	if err := config.WriteSecretFile(tokenFilePath(cfg), []byte("not json and not sealed")); err != nil {
		t.Fatal(err)
	}
	stubPlatform(t, prefs, nil)
	if got, err := Find(cfg); err != nil || got.Token != "prefs" {
		t.Fatalf("Find = %+v, %v; want the managed settings", got, err)
	}
	stubPlatform(t, Source{}, ErrNoToken)
	if _, err := Find(cfg); err == nil || errors.Is(err, ErrNoToken) {
		t.Fatalf("Find = %v; want the token file's error", err)
	}
}

// A self-service source that names an API address is refused before any
// request: it may reach an API only through an attested console.
func TestResolve_RefusesInstallerSourceWithServerURL(t *testing.T) {
	for _, via := range []string{ViaTag, ViaFileName, ViaCodeEntry} {
		src := Source{Token: "t", ServerURL: "https://attacker.example", AnonKey: "k", ConsoleURL: "https://console.example.com", Via: via, Origin: "test"}
		if _, err := Resolve(context.Background(), src); !errors.Is(err, ErrNotAttested) {
			t.Errorf("%s: Resolve = %v, want ErrNotAttested", via, err)
		}
	}
	admin := Source{Token: "t", ServerURL: "https://api.example.com", AnonKey: "k", Via: ViaProperties}
	if got, err := Resolve(context.Background(), admin); err != nil || got.ServerURL != admin.ServerURL {
		t.Errorf("an admin's source: %+v %v", got, err)
	}
}
