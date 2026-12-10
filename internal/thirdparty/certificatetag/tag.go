// SentinelGo's entry points to the vendored certificate_tag code (#612).
// Not part of the upstream file.

package certificatetag

import (
	"errors"
	"fmt"
)

// ErrNoTag means the binary is signed but carries no superfluous-cert tag.
var ErrNoTag = errors.New("no superfluous certificate tag")

// ReadTag returns the tag in contents, a signed MSI or PE file:
// the extension value of the dummy certificate. Taggers pad it, so it may
// end in zero bytes. contents may be modified (MSI parsing does).
//
// contents is a file the agent didn't make. The parser rejects the damage
// it knows about; a panic from any it doesn't is an error too, so a bad
// file can't take the enrolling process down.
func ReadTag(contents []byte) (tag []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			tag, err = nil, fmt.Errorf("malformed signed file: %v", r)
		}
	}()
	bin, err := NewBinary(contents)
	if err != nil {
		return nil, err
	}
	cert, _, err := bin.getSuperfluousCert()
	if err != nil {
		return nil, err
	}
	if cert == nil {
		return nil, ErrNoTag
	}
	for _, ext := range cert.Extensions {
		if !ext.Critical && ext.Id.Equal(oidChromeTag) {
			return ext.Value, nil
		}
	}
	return nil, ErrNoTag
}

// SetTag returns contents with its superfluous-cert tag set
// to tag, replacing any earlier one. The console does the same when it
// serves a download; the agent uses it only in tests.
func SetTag(contents, tag []byte) ([]byte, error) {
	bin, err := NewBinary(contents)
	if err != nil {
		return nil, err
	}
	return bin.SetSuperfluousCertTag(tag)
}
