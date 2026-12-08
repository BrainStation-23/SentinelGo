// Package seal encrypts the agent's secrets at rest with what the OS offers
// for it (#636): DPAPI on Windows, systemd-creds on Linux, a key in the
// System keychain on macOS. A sealed blob names its backend in a header, so
// it is opened the way it was sealed, and a plaintext file from an older
// agent is recognised as such.
//
// Sealing protects copies taken off the device (disk images, backups,
// support bundles). It does not protect against an administrator or root
// on the device, who can run as the agent; nothing can. Where no OS
// backend is available (a Linux without systemd-creds, a test run without
// root) the blob is stored under the "plain" backend, in a file the caller
// keeps root- or admin-only, and Backend says so.
package seal

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"sync"
)

// magic starts every sealed blob; a JSON or PEM file never does.
var magic = []byte("SGSEAL\x00")

const formatVersion = 1

// headerLen is the magic, the format version and the backend.
const headerLen = 7 + 2

// Size limits. What the agent seals is small (its state, a token, a key),
// so anything near these is a bug or a tampered file, and the bounds keep
// every size computation far from overflow. MaxBlob leaves room for each
// backend's overhead (DPAPI's header, systemd-creds' envelope, the GCM
// nonce and tag). MaxPlain is systemd-creds' own limit (1 MiB), so it is
// the same on every OS. Readers of sealed files must accept at least
// MaxBlob.
const (
	MaxPlain = 1 << 20
	MaxBlob  = MaxPlain + 64<<10
)

// ErrTooLarge means data is over MaxPlain, or a blob over MaxBlob.
var ErrTooLarge = errors.New("seal: data too large")

// Backend identifies how a blob was sealed.
type Backend byte

// Backends. The values are stored in blobs: never renumber them.
const (
	Plain        Backend = 0 // no encryption: the file's permissions are the only protection
	DPAPI        Backend = 1 // Windows DPAPI, machine scope
	SystemdCreds Backend = 2 // systemd-creds with the host key (Linux)
	Keychain     Backend = 3 // AES-256-GCM, key in the macOS System keychain
)

func (b Backend) String() string {
	switch b {
	case Plain:
		return "plain"
	case DPAPI:
		return "dpapi"
	case SystemdCreds:
		return "systemd-creds"
	case Keychain:
		return "keychain"
	}
	return fmt.Sprintf("backend %d", byte(b))
}

// ErrNotSealed means a blob has no seal header: a plaintext file an older
// agent wrote. Open returns it unchanged with this error, so a caller can
// accept it once and seal it on its next write.
var ErrNotSealed = errors.New("not sealed")

// Seal encrypts plain with this OS's backend, falling back to Plain when
// the backend isn't available here (logged once).
func Seal(plain []byte) ([]byte, error) {
	if len(plain) > MaxPlain {
		return nil, ErrTooLarge
	}
	backend, payload, err := sealPlatform(plain)
	if errors.Is(err, errUnavailable) {
		fallbackOnce.Do(func() { log.Printf("seal: %v; secrets are stored unencrypted in admin-only files", err) })
		backend, payload, err = Plain, append([]byte(nil), plain...), nil
	}
	if err != nil {
		return nil, fmt.Errorf("seal (%s): %w", backend, err)
	}
	if len(payload) > MaxBlob-headerLen {
		return nil, fmt.Errorf("seal (%s): %w", backend, ErrTooLarge)
	}
	out := make([]byte, 0, headerLen+len(payload))
	out = append(out, magic...)
	out = append(out, formatVersion, byte(backend))
	return append(out, payload...), nil
}

// Open decrypts a blob Seal made. A blob without a header is returned as
// it is, with ErrNotSealed.
func Open(blob []byte) ([]byte, error) {
	if !bytes.HasPrefix(blob, magic) {
		return blob, ErrNotSealed
	}
	if len(blob) > MaxBlob {
		return nil, ErrTooLarge
	}
	rest := blob[len(magic):]
	if len(rest) < 2 {
		return nil, errors.New("seal: truncated header")
	}
	if rest[0] != formatVersion {
		return nil, fmt.Errorf("seal: format version %d isn't supported", rest[0])
	}
	backend, payload := Backend(rest[1]), rest[2:]
	if backend == Plain {
		return append([]byte(nil), payload...), nil
	}
	plain, err := openPlatform(backend, payload)
	if err != nil {
		return nil, fmt.Errorf("seal: opening a %s blob: %w", backend, err)
	}
	return plain, nil
}

// BackendOf reports how blob was sealed; false when it isn't sealed.
func BackendOf(blob []byte) (Backend, bool) {
	if !bytes.HasPrefix(blob, magic) || len(blob) < headerLen {
		return Plain, false
	}
	return Backend(blob[len(magic)+1]), true
}

// errUnavailable means the OS backend can't be used here, so Seal stores
// the data under Plain.
var errUnavailable = errors.New("no OS secret store")

var fallbackOnce sync.Once

// errOtherOS is the error for a blob sealed by another OS's backend.
func errOtherOS(b Backend) error {
	return fmt.Errorf("%s blobs can't be opened on this OS", b)
}
