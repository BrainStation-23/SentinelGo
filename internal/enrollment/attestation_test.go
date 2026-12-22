package enrollment

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sentinelgo/internal/config"
)

// testBroker is a broker with a fresh root and intermediate, trusted by
// the agent for the test.
type testBroker struct {
	root, inter  ed25519.PrivateKey
	intermediate *SignedStatement
}

func signStatement(t *testing.T, k ed25519.PrivateKey, stmt string) *SignedStatement {
	t.Helper()
	return &SignedStatement{Statement: b64.EncodeToString([]byte(stmt)), Sig: b64.EncodeToString(ed25519.Sign(k, []byte(brokerSigContext+stmt)))}
}

func newTestBroker(t *testing.T) *testBroker {
	t.Helper()
	rootPub, root, _ := ed25519.GenerateKey(rand.Reader)
	interPub, inter, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().Unix()
	b := &testBroker{root: root, inter: inter}
	b.intermediate = signStatement(t, root, fmt.Sprintf(`{"v":1,"kind":"intermediate","key":%q,"key_id":"t","not_before":%d,"not_after":%d}`,
		b64.EncodeToString(interPub), now-3600, now+365*86400))
	prev := trustedRoots
	trustedRoots = []ed25519.PublicKey{rootPub}
	t.Cleanup(func() { trustedRoots = prev })
	return b
}

// attest is the broker's attestation for origin.
func (b *testBroker) attest(t *testing.T, origin string) *SignedStatement {
	t.Helper()
	now := time.Now().Unix()
	return signStatement(t, b.inter, fmt.Sprintf(`{"v":1,"kind":"console","origin":%q,"org":"Acme Ltd","trust":"managed","not_before":%d,"not_after":%d}`,
		origin, now-300, now+30*86400))
}

// The fixed vector shared with Compliance-OS's broker (#1392): test keys
// only (root seed all zeros, intermediate seed all ones).
func TestVerifyAttestation_Vector(t *testing.T) {
	roots := parseRoots("O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik")
	inter := &SignedStatement{
		Statement: "eyJ2IjoxLCJraW5kIjoiaW50ZXJtZWRpYXRlIiwia2V5IjoiaW9qajNYUUo4Wlg5VXRzdFBMcGRjc3BuQ2I4ZGxCSWI4M1NJQWJRUGIxdyIsImtleV9pZCI6InRlc3QtMSIsIm5vdF9iZWZvcmUiOjE3NjcyMjU2MDAsIm5vdF9hZnRlciI6MTc5ODc2MTYwMH0",
		Sig:       "7Np8W4fJBtB7jmLKXg6hDAjqUeYKuHBuDlW2DYLgZVZ8UNsvtAjdBge0vVW89hM8EK1LawdyOKkCYqUi4C0SCg",
	}
	att := &SignedStatement{
		Statement: "eyJ2IjoxLCJraW5kIjoiY29uc29sZSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS5hY21lLmV4YW1wbGUiLCJvcmciOiJBY21lIEx0ZCIsInRydXN0IjoibWFuYWdlZCIsIm5vdF9iZWZvcmUiOjE3ODAwMDAwMDAsIm5vdF9hZnRlciI6MTc4MjU5MjAwMH0",
		Sig:       "rZ7zddAYMvSm2yNM6h-XVBDGMwT9bRtc9D4pP6C14Dpfl0nnyQ5DtFNpWZ8mEPHk1hY8RJ3mdN63k7wFYbYkBg",
	}
	at := time.Unix(1781000000, 0)
	if org, err := verifyAttestation(roots, att, inter, "https://Console.Acme.example", at); err != nil || org != "Acme Ltd" {
		t.Fatalf("vector: %q %v", org, err)
	}
	if _, err := verifyAttestation(roots, att, inter, "https://console.acme.example", time.Unix(1790000000, 0)); err == nil {
		t.Error("an expired attestation was accepted")
	}
}

func TestVerifyAttestation_Refusals(t *testing.T) {
	b := newTestBroker(t)
	const console = "https://console.acme.example"
	now := time.Now()
	ok := b.attest(t, console)
	if org, err := verifyAttestation(trustedRoots, ok, b.intermediate, console, now); err != nil || org != "Acme Ltd" {
		t.Fatalf("valid chain: %q %v", org, err)
	}

	_, otherRoot, _ := ed25519.GenerateKey(rand.Reader)
	tampered := *ok
	tampered.Statement = b64.EncodeToString([]byte(`{"v":1,"kind":"console","origin":"https://console.acme.example","org":"Evil","trust":"managed","not_before":1,"not_after":9999999999}`))
	n := now.Unix()
	for name, c := range map[string]struct {
		att, inter *SignedStatement
		console    string
		roots      []ed25519.PublicKey
	}{
		"no roots":             {ok, b.intermediate, console, nil},
		"no attestation":       {nil, b.intermediate, console, trustedRoots},
		"no intermediate":      {ok, nil, console, trustedRoots},
		"another host":         {ok, b.intermediate, "https://evil.example", trustedRoots},
		"another path":         {ok, b.intermediate, console + "/x", trustedRoots},
		"tampered":             {&tampered, b.intermediate, console, trustedRoots},
		"wrong root":           {ok, signStatement(t, otherRoot, string(mustDecode(t, b.intermediate.Statement))), console, trustedRoots},
		"root signs console":   {signStatement(t, b.root, fmt.Sprintf(`{"v":1,"kind":"console","origin":%q,"org":"A","trust":"managed","not_before":%d,"not_after":%d}`, console, n-60, n+60)), b.intermediate, console, trustedRoots},
		"kind confusion":       {b.intermediate, b.intermediate, console, trustedRoots},
		"connected trust":      {signStatement(t, b.inter, fmt.Sprintf(`{"v":1,"kind":"console","origin":%q,"org":"A","trust":"connected","not_before":%d,"not_after":%d}`, console, n-60, n+60)), b.intermediate, console, trustedRoots},
		"http origin":          {signStatement(t, b.inter, fmt.Sprintf(`{"v":1,"kind":"console","origin":"http://console.acme.example","org":"A","trust":"managed","not_before":%d,"not_after":%d}`, n-60, n+60)), b.intermediate, "http://console.acme.example", trustedRoots},
		"expired":              {signStatement(t, b.inter, fmt.Sprintf(`{"v":1,"kind":"console","origin":%q,"org":"A","trust":"managed","not_before":%d,"not_after":%d}`, console, n-7200, n-3600)), b.intermediate, console, trustedRoots},
		"not yet valid":        {signStatement(t, b.inter, fmt.Sprintf(`{"v":1,"kind":"console","origin":%q,"org":"A","trust":"managed","not_before":%d,"not_after":%d}`, console, n+3600, n+7200)), b.intermediate, console, trustedRoots},
		"expired intermediate": {ok, signStatement(t, b.root, fmt.Sprintf(`{"v":1,"kind":"intermediate","key":%q,"not_before":%d,"not_after":%d}`, b64.EncodeToString(b.inter.Public().(ed25519.PublicKey)), n-7200, n-3600)), console, trustedRoots},
		"bad base64":           {&SignedStatement{Statement: "!!", Sig: ok.Sig}, b.intermediate, console, trustedRoots},
	} {
		t.Run(name, func(t *testing.T) {
			org, err := verifyAttestation(c.roots, c.att, c.inter, c.console, now)
			if !errors.Is(err, ErrNotAttested) {
				t.Errorf("verifyAttestation = %q, %v; want ErrNotAttested", org, err)
			}
		})
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The source tree pins no broker, and the list parser skips junk.
func TestBrokerRoots(t *testing.T) {
	if brokerRootKeys != "" && len(parseRoots(brokerRootKeys)) == 0 {
		t.Errorf("brokerRootKeys %q holds no valid key", brokerRootKeys)
	}
	if got := parseRoots("O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik, junk,,iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"); len(got) != 2 {
		t.Errorf("parseRoots kept %d keys, want 2", len(got))
	}
}

// consoleServer is a console with a discovery document (with att and
// inter, when set) and the API's enroll function. It counts enroll calls.
func consoleServer(t *testing.T, doc func(origin string) map[string]any) (*httptest.Server, *int) {
	t.Helper()
	calls := 0
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case DiscoveryPath:
			d := map[string]any{"version": 1, "supabase_url": srv.URL + "/api", "anon_key": "anon"}
			for k, v := range doc(srv.URL) {
				d[k] = v
			}
			_ = json.NewEncoder(w).Encode(d)
		case "/api/functions/v1/" + enrollFunction:
			calls++
			_ = json.NewEncoder(w).Encode(map[string]string{"agent_id": "a-1", "agent_secret": "s"})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	useDiscoveryClient(t, srv)
	prev := httpClient
	httpClient = srv.Client()
	t.Cleanup(func() { httpClient = prev })
	stubPlatform(t, Source{}, ErrNoToken)
	return srv, &calls
}

// A self-service code enrolls with an attested console and records the
// organization (#632).
func TestEnroll_AttestedConsole(t *testing.T) {
	b := newTestBroker(t)
	srv, calls := consoleServer(t, func(origin string) map[string]any {
		return map[string]any{"attestation": b.attest(t, origin), "intermediate": b.intermediate}
	})
	cfg := tempConfig(t)
	writeToken(t, cfg, map[string]string{"enrollment_token": "code", "console_url": srv.URL, "enrolled_via": ViaFileName})
	if err := Enroll(context.Background(), cfg, Identity{}, connectYes); err != nil {
		t.Fatal(err)
	}
	saved, err := config.Load(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	if *calls != 1 || saved.AgentID != "a-1" || saved.ConsoleOrg != "Acme Ltd" || saved.EnrolledVia != ViaFileName {
		t.Errorf("calls %d agent %q org %q via %q", *calls, saved.AgentID, saved.ConsoleOrg, saved.EnrolledVia)
	}
}

// Without a valid attestation, a self-service code (file name, tag, typed
// code) never reaches the console's API, and the agent retries later. An
// admin channel that names a console needs none.
func TestEnroll_UnattestedConsole(t *testing.T) {
	for _, via := range []string{ViaFileName, ViaTag, ViaCodeEntry} {
		t.Run(via, func(t *testing.T) {
			b := newTestBroker(t)
			srv, calls := consoleServer(t, func(string) map[string]any {
				// Another console's genuine attestation, copied.
				return map[string]any{"attestation": b.attest(t, "https://console.acme.example"), "intermediate": b.intermediate}
			})
			cfg := tempConfig(t)
			tokenFile := writeToken(t, cfg, map[string]string{"enrollment_token": "code", "console_url": srv.URL, "enrolled_via": via})
			err := Enroll(context.Background(), cfg, Identity{}, nil)
			if !errors.Is(err, ErrNotAttested) || errors.Is(err, ErrRejected) {
				t.Errorf("Enroll = %v, want ErrNotAttested", err)
			}
			if *calls != 0 || !Needed(cfg) {
				t.Errorf("enrolled anyway: %d calls", *calls)
			}
			if !strings.Contains(err.Error(), "it is for") {
				t.Errorf("error doesn't say why: %v", err)
			}
			if _, statErr := readFile(tokenFile); statErr != nil {
				t.Errorf("the saved code was dropped: %v", statErr)
			}
		})
	}

	t.Run("admin channel", func(t *testing.T) {
		trustedRoots = nil
		srv, calls := consoleServer(t, func(string) map[string]any { return nil })
		cfg := tempConfig(t)
		writeToken(t, cfg, map[string]string{"enrollment_token": "tok", "console_url": srv.URL})
		if err := Enroll(context.Background(), cfg, Identity{}, nil); err != nil || *calls != 1 {
			t.Errorf("Enroll = %v, %d calls; an admin's console needs no attestation", err, *calls)
		}
	})
}
