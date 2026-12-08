package uploadproxy

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"sentinelgo/internal/seal"
)

// The CA's private key is sealed by the OS (#636), and a plaintext key an
// older agent wrote is loaded once and sealed.
func TestCAKeyIsSealed(t *testing.T) {
	dir := t.TempDir()
	ca, err := loadOrCreateCA(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, CAKeyFile)
	blob, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if b, ok := seal.BackendOf(blob); !ok {
		t.Fatal("the CA key isn't sealed")
	} else if b != seal.Plain && bytes.Contains(blob, []byte("-----BEGIN ")) {
		t.Fatalf("a %s key file holds a PEM key", b)
	}

	// An older agent's plaintext key.
	der, err := x509.MarshalPKCS8PrivateKey(ca.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := loadOrCreateCA(dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if !again.cert.Equal(ca.cert) {
		t.Fatal("a new CA replaced the existing one")
	}
	blob, err = os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := seal.BackendOf(blob); !ok {
		t.Fatal("the plaintext key wasn't sealed")
	}
}
