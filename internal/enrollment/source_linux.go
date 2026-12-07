//go:build linux

package enrollment

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// TokenMayArriveLater: Ansible, cloud-init or another tool can write the
// admin file after the package installed the agent (#627), so with no
// token yet the agent waits for one.
const TokenMayArriveLater = true

// adminFile is the Linux admin channel (#627), Linux's equivalent of macOS
// managed preferences and the Windows policy key: the token, and either
// the console's address or the API URL and key, in the same JSON as
// enrollment.json. Configuration management writes it; the agent never
// changes or deletes it. Vars for tests.
var (
	adminFile = "/etc/sentinelgo/enrollment.json"
	adminUID  = uint32(0)
)

// maxAdminFile caps the file; it is a few hundred bytes.
const maxAdminFile = 64 << 10

// platformSource reads the admin file. No file, or one without a token,
// is ErrNoToken.
func platformSource() (Source, error) {
	b, err := readAdminFile(adminFile)
	if errors.Is(err, os.ErrNotExist) {
		return Source{}, ErrNoToken
	}
	if err != nil {
		return Source{}, err
	}
	var f tokenFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return Source{}, fmt.Errorf("%s: %w", adminFile, err)
	}
	if f.Via != "" {
		return Source{}, fmt.Errorf("%s: enrolled_via isn't a setting", adminFile)
	}
	if strings.TrimSpace(f.Token) == "" {
		return Source{}, ErrNoToken
	}
	return validate(Source{Token: f.Token, ServerURL: f.ServerURL, AnonKey: f.AnonKey, ConsoleURL: f.ConsoleURL,
		Via: ViaAdminFile, Origin: adminFile})
}

// readAdminFile reads path only when it is a regular file that root owns
// and no one else can read or write: whoever can write it chooses the
// server the agent enrolls with, and whoever can read it can spend the
// token first.
func readAdminFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a fixed path (a var only for tests)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || st.Uid != adminUID || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is ignored: it must be a file owned by root with mode 0600", path)
	}
	return io.ReadAll(io.LimitReader(f, maxAdminFile))
}
