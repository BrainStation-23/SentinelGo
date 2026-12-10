package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A statement the tool signs verifies with the agent's rule: the context
// string, then the statement bytes as sent.
func TestSign(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := sign(priv, []byte(`{"v":1}`))
	stmt, _ := b64.DecodeString(s.Statement)
	sig, _ := b64.DecodeString(s.Sig)
	if string(stmt) != `{"v":1}` || !ed25519.Verify(pub, []byte("SentinelGo broker v1\x00"+string(stmt)), sig) {
		t.Errorf("sign = %+v", s)
	}
}

func TestWriteRoots(t *testing.T) {
	out := filepath.Join(t.TempDir(), "roots.go")
	const k = "O2onvM62pC1io6jQKm8Nc2UyFXcd4kOmOsBIoYtZ2ik"
	if err := writeRoots([]string{"-keys", k + ", " + k, "-out", out}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), `const brokerRootKeys = "`+k+","+k+`"`) {
		t.Errorf("wrote:\n%s", b)
	}
	for _, keys := range []string{"", "junk", k + "," + k + "," + k, "AAAA"} {
		if err := writeRoots([]string{"-keys", keys, "-out", out}); err == nil {
			t.Errorf("roots %q accepted", keys)
		}
	}
}
