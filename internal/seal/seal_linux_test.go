//go:build linux

package seal

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestSeal_SystemdCreds(t *testing.T) {
	var calls []string
	stubTool(t, true, func(stdin []byte, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "encrypt":
			return append([]byte("ENC:"), stdin...), nil
		case "decrypt":
			return bytes.TrimPrefix(stdin, []byte("ENC:")), nil
		}
		return nil, errors.New("unexpected")
	})
	blob, err := Seal([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := BackendOf(blob); b != SystemdCreds {
		t.Fatalf("backend %s", b)
	}
	got, err := Open(blob)
	if err != nil || string(got) != "secret" {
		t.Fatalf("%q %v", got, err)
	}
	want := []string{"encrypt --with-key=host --name=sentinelgo - -", "decrypt --name=sentinelgo - -"}
	if strings.Join(calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls %q, want %q", calls, want)
	}
}

// A system where systemd-creds can't encrypt keeps the data, unencrypted;
// a blob it sealed but can't open is an error, never empty data.
func TestSeal_SystemdCredsFailures(t *testing.T) {
	stubTool(t, true, func([]byte, string, ...string) ([]byte, error) { return nil, errors.New("no host key") })
	blob, err := Seal([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := BackendOf(blob); b != Plain {
		t.Fatalf("backend %s, want plain", b)
	}
	sealed := append(append([]byte(nil), magic...), formatVersion, byte(SystemdCreds), 'c')
	if _, err := Open(sealed); err == nil {
		t.Fatal("opened a blob systemd-creds refused")
	}
}
