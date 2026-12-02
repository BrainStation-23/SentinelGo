//go:build !windows

package dialog

import "context"

// Supported is false: only Windows has the dialog so far (#581: Windows
// first, then macOS, then Linux).
const Supported = false

// Show isn't available on this OS yet.
func Show(context.Context, Ask) (string, error) { return "", ErrUnavailable }
