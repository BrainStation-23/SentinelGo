package enrollment

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync"
)

// Question is what the signed-in user is asked before a self-service code
// (an installer's file name or tag, a typed code) is used (#631): connect
// this device to Console, which a broker verified for Org?
type Question struct {
	// Console is the console's host, e.g. "console.acme.com".
	Console string
	// Org is the organization the broker attested for the console (#632).
	Org string
}

// Confirm asks the signed-in user a Question. true means Connect. false
// with a nil error means they chose Don't connect. An error means no answer
// yet (no one signed in, the dialog closed or timed out): ask again later.
type Confirm func(ctx context.Context, q Question) (bool, error)

// ErrDeclined means the signed-in user chose not to connect this device.
// The code they were asked about is deleted, so it is never asked about
// again; the agent stays unenrolled until another source arrives.
var ErrDeclined = errors.New("the signed-in user chose not to connect this device")

// ErrNotConfirmed means the signed-in user hasn't answered yet. The code is
// kept and the question is asked again on the next attempt.
var ErrNotConfirmed = errors.New("waiting for the signed-in user to confirm the connection")

// declined is the fingerprint of the last code a user declined. Deleting
// the code is what stops the question; this covers a code whose file
// couldn't be deleted, so the user isn't asked again while the agent runs.
var declined struct {
	sync.Mutex
	key [sha256.Size]byte
	set bool
}

func wasDeclined(key [sha256.Size]byte) bool {
	declined.Lock()
	defer declined.Unlock()
	return declined.set && declined.key == key
}

func setDeclined(key [sha256.Size]byte) {
	declined.Lock()
	defer declined.Unlock()
	declined.key, declined.set = key, true
}

// confirmSource asks the signed-in user before a self-service source is
// exchanged (#631). Admin channels never ask: the device's admin chose the
// server. A source with no way to ask (nil confirm) is never used silently.
func confirmSource(ctx context.Context, src Source, key [sha256.Size]byte, confirm Confirm) error {
	if !src.fromInstaller() {
		return nil
	}
	if wasDeclined(key) {
		return fmt.Errorf("the code from %s: %w", src.Origin, ErrDeclined)
	}
	if confirm == nil {
		return fmt.Errorf("the code from %s: %w: this agent can't ask", src.Origin, ErrNotConfirmed)
	}
	yes, err := confirm(ctx, Question{Console: consoleHost(src.ConsoleURL), Org: src.ConsoleOrg})
	if err != nil {
		return fmt.Errorf("the code from %s: %w: %v", src.Origin, ErrNotConfirmed, err)
	}
	if yes {
		return nil
	}
	setDeclined(key)
	if src.file != "" {
		if err := os.Remove(src.file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the code from %s: %w; deleting it failed: %v", src.Origin, ErrDeclined, err)
		}
	}
	return fmt.Errorf("the code from %s: %w; it was deleted", src.Origin, ErrDeclined)
}

// consoleHost is the host of a normalized console URL, or the URL itself if
// it has none.
func consoleHost(console string) string {
	if u, err := url.Parse(console); err == nil && u.Host != "" {
		return u.Host
	}
	return console
}
