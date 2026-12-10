//go:build windows

package seal

import (
	"bytes"
	"testing"
)

func TestSeal_WindowsUsesDPAPI(t *testing.T) {
	blob, err := Seal([]byte("agent secret"))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := BackendOf(blob); b != DPAPI {
		t.Fatalf("backend %s, want dpapi", b)
	}
	// A changed byte fails DPAPI's integrity check instead of decrypting
	// to something else.
	blob[len(blob)-1] ^= 0xff
	if _, err := Open(blob); err == nil {
		t.Fatal("opened a damaged blob")
	}
}

// The blob is bound to the agent's entropy: DPAPI with other entropy, as
// another program would use, doesn't open it.
func TestSeal_DPAPIEntropy(t *testing.T) {
	sealed, err := dpapi([]byte("x"), true)
	if err != nil {
		t.Fatal(err)
	}
	saved := entropy
	entropy = []byte("someone else")
	defer func() { entropy = saved }()
	if got, err := dpapi(sealed, false); err == nil && bytes.Equal(got, []byte("x")) {
		t.Fatal("opened with other entropy")
	}
}
