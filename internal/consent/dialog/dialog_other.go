//go:build !windows && !darwin

package dialog

import "context"

// Supported is false: only Windows and macOS have the dialog so far (#581:
// Windows first, then macOS, then Linux, #587).
const Supported = false

// Show isn't available on this OS yet.
func Show(context.Context, Ask) (string, error) { return "", ErrUnavailable }
