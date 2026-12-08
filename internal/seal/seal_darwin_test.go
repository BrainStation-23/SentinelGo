//go:build darwin

package seal

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// fakeKeychain stands in for /usr/bin/security with one item.
func fakeKeychain(t *testing.T) *string {
	t.Helper()
	item := new(string)
	keyHex = ""
	t.Cleanup(func() { keyHex = "" })
	stubTool(t, true, func(stdin []byte, name string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "seal-key") && len(args) > 0 && args[0] != "find-generic-password" {
			t.Fatalf("the key was passed on the command line: %q", args)
		}
		switch args[0] {
		case "find-generic-password":
			if *item == "" {
				return nil, errors.New("exit status 44: item not found")
			}
			return []byte(*item + "\n"), nil
		case "-i":
			f := strings.Fields(string(stdin))
			if len(f) < 7 || f[0] != "add-generic-password" {
				return nil, errors.New("unexpected command")
			}
			*item = f[6]
			return nil, nil
		}
		return nil, errors.New("unexpected")
	})
	return item
}

func TestSeal_Keychain(t *testing.T) {
	item := fakeKeychain(t)
	blob, err := Seal([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := BackendOf(blob); b != Keychain || bytes.Contains(blob, []byte("secret")) {
		t.Fatalf("backend %s", b)
	}
	if len(*item) != 64 {
		t.Fatalf("key %q", *item)
	}
	keyHex = "" // a new process reads the key back
	if got, err := Open(blob); err != nil || string(got) != "secret" {
		t.Fatalf("%q %v", got, err)
	}
}
