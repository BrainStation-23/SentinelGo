package enrollment

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// testPolicyKey points the policy source at a throwaway key under HKCU
// (writing HKLM\SOFTWARE\Policies needs an administrator) and returns a
// function that sets its values, creating the key on first use.
func testPolicyKey(t *testing.T) (set func(name, value string)) {
	t.Helper()
	path := fmt.Sprintf(`Software\SentinelGoTest\%s-%d`, t.Name(), time.Now().UnixNano())
	prevRoot, prevPath := policyRoot, policyPath
	policyRoot, policyPath = registry.CURRENT_USER, path
	t.Cleanup(func() {
		policyRoot, policyPath = prevRoot, prevPath
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\SentinelGoTest`) // only when empty
	})
	return func(name, value string) {
		t.Helper()
		k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = k.Close() }()
		if err := k.SetStringValue(name, value); err != nil {
			t.Fatal(err)
		}
	}
}

// Windows reads the token from the policy registry key (#613), a token set
// after install included.
func TestPlatformSource_PolicyKey(t *testing.T) {
	set := testPolicyKey(t)
	if _, err := platformSource(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("no key: %v", err)
	}
	set("ServerURL", "https://api.example.com/")
	set("AnonKey", "anon")
	if _, err := platformSource(); !errors.Is(err, ErrNoToken) {
		t.Fatalf("key without a token: %v", err)
	}

	// Intune or a GPO sets the token later: the next attempt finds it.
	set("EnrollmentToken", " tok ")
	src, err := platformSource()
	if err != nil || src.Token != "tok" || src.ServerURL != "https://api.example.com" || src.AnonKey != "anon" ||
		src.Via != ViaPolicy || src.file != "" {
		t.Fatalf("src %+v err %v", src, err)
	}
}

// ConsoleURL takes the place of ServerURL and AnonKey; the console's
// discovery document supplies them.
func TestPlatformSource_PolicyKeyConsole(t *testing.T) {
	set := testPolicyKey(t)
	set("EnrollmentToken", "tok")
	set("ConsoleURL", "https://console.example.com/")
	src, err := platformSource()
	if err != nil || src.ConsoleURL != "https://console.example.com" || src.ServerURL != "" || src.Via != ViaPolicy {
		t.Fatalf("src %+v err %v", src, err)
	}
}

// A token without a server, an http server or console, or a value of the
// wrong type is an error, not a silent wait.
func TestPlatformSource_PolicyKeyInvalid(t *testing.T) {
	for name, values := range map[string]map[string]string{
		"no server":      {"EnrollmentToken": "tok"},
		"no key":         {"EnrollmentToken": "tok", "ServerURL": "https://api.example.com"},
		"http server":    {"EnrollmentToken": "tok", "ServerURL": "http://api.example.com", "AnonKey": "a"},
		"http console":   {"EnrollmentToken": "tok", "ConsoleURL": "http://console.example.com"},
		"console + half": {"EnrollmentToken": "tok", "ConsoleURL": "https://console.example.com", "ServerURL": "https://api.example.com"},
		"console + both": {"EnrollmentToken": "tok", "ConsoleURL": "https://console.example.com", "ServerURL": "https://api.example.com", "AnonKey": "a"},
	} {
		t.Run(name, func(t *testing.T) {
			set := testPolicyKey(t)
			for k, v := range values {
				set(k, v)
			}
			if src, err := platformSource(); err == nil || errors.Is(err, ErrNoToken) {
				t.Errorf("accepted: %+v %v", src, err)
			}
		})
	}

	t.Run("dword", func(t *testing.T) {
		set := testPolicyKey(t)
		set("EnrollmentToken", "tok")
		k, err := registry.OpenKey(registry.CURRENT_USER, policyPath, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = k.Close() }()
		if err := k.SetDWordValue("ServerURL", 1); err != nil {
			t.Fatal(err)
		}
		if _, err := platformSource(); err == nil || errors.Is(err, ErrNoToken) {
			t.Errorf("a DWORD ServerURL was accepted: %v", err)
		}
	})

	// Without a token the key doesn't count, whatever else is in it.
	t.Run("dword without token", func(t *testing.T) {
		testPolicyKey(t)("AnonKey", "a")
		k, err := registry.OpenKey(registry.CURRENT_USER, policyPath, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = k.Close() }()
		if err := k.SetDWordValue("ServerURL", 1); err != nil {
			t.Fatal(err)
		}
		if _, err := platformSource(); !errors.Is(err, ErrNoToken) {
			t.Errorf("platformSource = %v, want ErrNoToken", err)
		}
	})
}

// The policy key sits between properties and the installer's code: it wins
// over a tag or a typed code, and loses to MSI properties.
func TestFind_PolicyPrecedence(t *testing.T) {
	set := testPolicyKey(t)
	set("EnrollmentToken", "policy")
	set("ConsoleURL", "https://console.example.com")
	cfg := tempConfig(t)

	writeToken(t, cfg, map[string]string{"enrollment_token": "typed", "console_url": "https://other.example.com", "enrolled_via": ViaCodeEntry})
	if src, err := Find(cfg); err != nil || src.Token != "policy" || src.Via != ViaPolicy {
		t.Errorf("policy vs typed code: %+v %v", src, err)
	}
	writeToken(t, cfg, map[string]string{"enrollment_token": "props", "server_url": "https://api.example.com", "anon_key": "k"})
	if src, err := Find(cfg); err != nil || src.Token != "props" {
		t.Errorf("properties vs policy: %+v %v", src, err)
	}
}

func TestTokenMayArriveLater_Windows(t *testing.T) {
	if !TokenMayArriveLater {
		t.Error("a policy key can arrive after install: the agent must wait for it")
	}
}
