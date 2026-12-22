package enrollment

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"

	"sentinelgo/internal/config"
)

// connectYes is a user who chooses Connect.
func connectYes(context.Context, Question) (bool, error) { return true, nil }

// attestedSetup is a console the broker attests, with a self-service code
// for it saved; it returns the config, the code's file and the count of
// exchange requests.
func attestedSetup(t *testing.T, via string) (cfg *config.Config, tokenFile string, calls *int) {
	t.Helper()
	t.Cleanup(func() {
		declined.Lock()
		declined.set = false
		declined.Unlock()
	})
	b := newTestBroker(t)
	srv, calls := consoleServer(t, func(origin string) map[string]any {
		return map[string]any{"attestation": b.attest(t, origin), "intermediate": b.intermediate}
	})
	cfg = tempConfig(t)
	tokenFile = writeToken(t, cfg, map[string]string{"enrollment_token": "code", "console_url": srv.URL, "enrolled_via": via})
	return cfg, tokenFile, calls
}

// The signed-in user is asked, with the console's host and the organization
// the broker verified, before a self-service code is used (#631); Connect
// enrolls.
func TestEnroll_FirstConnect_Connect(t *testing.T) {
	for _, via := range []string{ViaFileName, ViaTag, ViaCodeEntry} {
		t.Run(via, func(t *testing.T) {
			b := newTestBroker(t)
			srv, calls := consoleServer(t, func(origin string) map[string]any {
				return map[string]any{"attestation": b.attest(t, origin), "intermediate": b.intermediate}
			})
			cfg := tempConfig(t)
			writeToken(t, cfg, map[string]string{"enrollment_token": "code", "console_url": srv.URL, "enrolled_via": via})
			var asked []Question
			err := Enroll(context.Background(), cfg, Identity{}, func(_ context.Context, q Question) (bool, error) {
				asked = append(asked, q)
				return true, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(srv.URL)
			if len(asked) != 1 || asked[0].Console != u.Host || asked[0].Org != "Acme Ltd" {
				t.Errorf("asked %+v, want once about %s for Acme Ltd", asked, u.Host)
			}
			if *calls != 1 || Needed(cfg) {
				t.Errorf("not enrolled after Connect: %d calls", *calls)
			}
		})
	}
}

// Don't connect: nothing is sent to the console, the code is deleted, and
// the agent stays unenrolled without asking again.
func TestEnroll_FirstConnect_Decline(t *testing.T) {
	cfg, tokenFile, calls := attestedSetup(t, ViaFileName)
	asks := 0
	no := func(context.Context, Question) (bool, error) { asks++; return false, nil }

	err := Enroll(context.Background(), cfg, Identity{}, no)
	if !errors.Is(err, ErrDeclined) || errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("Enroll = %v, want ErrDeclined", err)
	}
	if *calls != 0 || !Needed(cfg) {
		t.Errorf("enrolled anyway: %d calls", *calls)
	}
	if _, err := os.Stat(tokenFile); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the declined code is still saved: %v", err)
	}
	if err := Enroll(context.Background(), cfg, Identity{}, no); !errors.Is(err, ErrNoToken) {
		t.Errorf("after declining: %v, want ErrNoToken", err)
	}
	if asks != 1 {
		t.Errorf("asked %d times, want once", asks)
	}
}

// A code the user declined isn't asked about again while the agent runs,
// even if it is saved again (or couldn't be deleted).
func TestEnroll_FirstConnect_DeclinedNotAskedAgain(t *testing.T) {
	cfg, tokenFile, calls := attestedSetup(t, ViaFileName)
	saved, err := os.ReadFile(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	asks := 0
	no := func(context.Context, Question) (bool, error) { asks++; return false, nil }
	if err := Enroll(context.Background(), cfg, Identity{}, no); !errors.Is(err, ErrDeclined) {
		t.Fatalf("Enroll = %v", err)
	}
	if err := os.WriteFile(tokenFile, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Enroll(context.Background(), cfg, Identity{}, no); !errors.Is(err, ErrDeclined) {
		t.Errorf("same code again: %v, want ErrDeclined", err)
	}
	if asks != 1 || *calls != 0 {
		t.Errorf("asked %d times, %d exchanges; want 1 and 0", asks, *calls)
	}
}

// No answer yet (no one signed in, the dialog closed or timed out, no way
// to ask): the code is kept and nothing is sent; a later Connect enrolls.
func TestEnroll_FirstConnect_NoAnswer(t *testing.T) {
	cfg, tokenFile, calls := attestedSetup(t, ViaTag)

	for name, confirm := range map[string]Confirm{
		"no answer": func(context.Context, Question) (bool, error) { return false, errors.New("no one is signed in") },
		"can't ask": nil,
	} {
		err := Enroll(context.Background(), cfg, Identity{}, confirm)
		if !errors.Is(err, ErrNotConfirmed) || errors.Is(err, ErrDeclined) {
			t.Errorf("%s: Enroll = %v, want ErrNotConfirmed", name, err)
		}
		if _, err := readFile(tokenFile); err != nil {
			t.Errorf("%s: the code was dropped: %v", name, err)
		}
	}
	if *calls != 0 {
		t.Fatalf("sent %d exchanges without an answer", *calls)
	}
	if err := Enroll(context.Background(), cfg, Identity{}, connectYes); err != nil || *calls != 1 {
		t.Errorf("Connect later: %v, %d calls", err, *calls)
	}
}

// Admin channels never ask: the device's admin chose the server.
func TestEnroll_FirstConnect_AdminChannelNotAsked(t *testing.T) {
	trustedRoots = nil
	srv, calls := consoleServer(t, func(string) map[string]any { return nil })
	cfg := tempConfig(t)
	writeToken(t, cfg, map[string]string{"enrollment_token": "tok", "console_url": srv.URL})
	asked := false
	err := Enroll(context.Background(), cfg, Identity{}, func(context.Context, Question) (bool, error) {
		asked = true
		return false, nil
	})
	if err != nil || *calls != 1 || asked {
		t.Errorf("Enroll = %v, %d calls, asked %v; an admin's token is used without asking", err, *calls, asked)
	}
}

func TestConsoleHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://console.acme.com":        "console.acme.com",
		"https://console.acme.com:8443/x": "console.acme.com:8443",
		"not a url":                       "not a url",
	} {
		if got := consoleHost(in); got != want {
			t.Errorf("consoleHost(%q) = %q, want %q", in, got, want)
		}
	}
}
