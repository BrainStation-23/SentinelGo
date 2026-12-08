package enrollment

import (
	"bytes"
	"os"
	"testing"

	"sentinelgo/internal/config"
	"sentinelgo/internal/seal"
)

// The saved token is sealed (#636), and a plaintext file an older
// installer saved is still read.
func TestTokenFileIsSealed(t *testing.T) {
	cfg := tempConfig(t)
	path, err := WriteToken(cfg, "tok-123456", "https://api.example.com", "anon", "")
	if err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b, ok := seal.BackendOf(blob)
	if !ok {
		t.Fatal("the token file isn't sealed")
	}
	if b != seal.Plain && bytes.Contains(blob, []byte("tok-123456")) {
		t.Fatalf("a %s token file holds the token in plaintext", b)
	}
	if src, err := readFile(path); err != nil || src.Token != "tok-123456" {
		t.Fatalf("%+v %v", src, err)
	}

	legacy := []byte(`{"enrollment_token":"old-tok","server_url":"https://api.example.com","anon_key":"anon"}`)
	if err := config.WriteSecretFile(path, legacy); err != nil {
		t.Fatal(err)
	}
	if src, err := readFile(path); err != nil || src.Token != "old-tok" {
		t.Fatalf("plaintext from an older version: %+v %v", src, err)
	}
}
