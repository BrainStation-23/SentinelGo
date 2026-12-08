package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteSecretFile_ReplacesAtomicallyAndLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.json")
	for _, body := range []string{`{"v":1}`, `{"v":2}`} {
		if err := WriteSecretFile(path, []byte(body)); err != nil {
			t.Fatal(err)
		}
		got, err := ReadSecretFile(path, 1<<10)
		if err != nil || string(got) != body {
			t.Fatalf("read %q %v, want %q", got, err, body)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("directory holds %v, want only secret.json", names)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("mode %v, want owner-only", info.Mode().Perm())
		}
	}
}

// A "<name>.tmp" already there, as a user could leave one, is left alone.
func TestWriteSecretFile_IgnoresExistingTempName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enrollment.json")
	if err := os.WriteFile(path+".tmp", []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteSecretFile(path, []byte("saved")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path + ".tmp"); err != nil || string(b) != "planted" {
		t.Fatalf("the planted file: %q %v", b, err)
	}
	if b, err := ReadSecretFile(path, 1<<10); err != nil || string(b) != "saved" {
		t.Fatalf("the saved file: %q %v", b, err)
	}
}

func TestReadSecretFile_Limit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret.json")
	if err := WriteSecretFile(path, []byte(strings.Repeat("x", 11))); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecretFile(path, 10); err == nil {
		t.Fatal("read a file over the limit")
	}
	if b, err := ReadSecretFile(path, 11); err != nil || len(b) != 11 {
		t.Fatalf("at the limit: %d %v", len(b), err)
	}
}
