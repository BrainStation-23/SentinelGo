//go:build !darwin && !windows

package mdmenroll

import "context"

// ConsoleSession: the agent enrolls Macs and Windows PCs only.
func ConsoleSession() (Session, bool) { return Session{}, false }

// ConsoleLocked: this platform's console isn't read here; known is false.
func ConsoleLocked(string) (locked, known bool) { return false, false }

// RenewADE: Automated Device Enrollment is Apple's.
var RenewADE func(ctx context.Context) error

// OpenProfileForUser is nil: this platform can't present a profile.
var OpenProfileForUser func(name string, data []byte, title, message string) error

// OfferEnrollForUser is nil: the Enroll now offer is the Mac's.
var OfferEnrollForUser func(ctx context.Context, title, message string) (bool, error)

// UserActive is nil: only a Mac waits for its user before presenting.
var UserActive func(s Session) bool

// OpenURLForUser is nil: enrollment links are Windows'.
var OpenURLForUser func(url string) error

// RegisterWindows and UnregisterWindows are Windows'.
var (
	RegisterWindows   func(upn, discoveryURL, accessToken string) error
	UnregisterWindows func(enrollmentID string) error
)
