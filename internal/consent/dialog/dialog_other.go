//go:build !windows && !darwin && !linux

package dialog

import "context"

// available is false: no dialog on this OS.
func available() bool { return false }

// Show isn't available on this OS yet.
func Show(context.Context, Ask) (string, error) { return "", ErrUnavailable }

// showMessage isn't available on this OS yet.
func showMessage(context.Context, Msg) (string, error) { return "", ErrUnavailable }
