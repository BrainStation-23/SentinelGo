//go:build darwin

package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// The key is a generic password in the System keychain, which only root
// can change; the security tool that creates it is the only app allowed
// to read it back without a prompt.
const (
	keychainPath    = "/Library/Keychains/System.keychain"
	keychainService = "com.sentinelgo.agent"
	keychainAccount = "seal-key"
	securityTool    = "/usr/bin/security"
)

var (
	keyMu  sync.Mutex
	keyHex string // cached once read or created
)

func sealPlatform(plain []byte) (Backend, []byte, error) {
	if !isRoot() {
		return Plain, nil, fmt.Errorf("%w: the System keychain needs root", errUnavailable)
	}
	key, err := sealKey(true)
	if err != nil {
		return Plain, nil, fmt.Errorf("%w: %v", errUnavailable, err)
	}
	gcm, err := newGCM(key)
	if err != nil {
		return Plain, nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Plain, nil, err
	}
	return Keychain, gcm.Seal(nonce, nonce, plain, []byte(keychainService)), nil
}

func openPlatform(b Backend, payload []byte) ([]byte, error) {
	if b != Keychain {
		return nil, errOtherOS(b)
	}
	key, err := sealKey(false)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(payload) < gcm.NonceSize() {
		return nil, errors.New("truncated")
	}
	nonce, ct := payload[:gcm.NonceSize()], payload[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, []byte(keychainService))
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealKey reads the key from the keychain, creating it first when create
// is set and there is none.
func sealKey(create bool) ([]byte, error) {
	keyMu.Lock()
	defer keyMu.Unlock()
	if keyHex == "" {
		h, err := readKey()
		if err != nil && create {
			h, err = createKey()
		}
		if err != nil {
			return nil, err
		}
		keyHex = h
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return nil, errors.New("the keychain's seal key isn't 32 hex-encoded bytes")
	}
	return key, nil
}

func readKey() (string, error) {
	out, err := runCmd(nil, securityTool, "find-generic-password", "-s", keychainService, "-a", keychainAccount, "-w", keychainPath)
	if err != nil {
		return "", fmt.Errorf("reading the seal key from the System keychain: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// createKey adds a random key. It goes through `security -i`, which reads
// the command from stdin, so the key never appears on a command line. Two
// agents creating it at once: the second add fails and the first's key is
// read back.
func createKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	h := hex.EncodeToString(b)
	cmd := fmt.Sprintf("add-generic-password -s %s -a %s -w %s %s\n", keychainService, keychainAccount, h, keychainPath)
	if _, err := runCmd([]byte(cmd), securityTool, "-i"); err != nil {
		return "", fmt.Errorf("adding the seal key to the System keychain: %w", err)
	}
	got, err := readKey()
	if err != nil {
		return "", err
	}
	return got, nil
}
