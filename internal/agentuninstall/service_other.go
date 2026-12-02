//go:build !windows

package agentuninstall

import "errors"

var errNotWindows = errors.New("only on Windows")

func stopWindowsService() error   { return errNotWindows }
func deleteWindowsService() error { return errNotWindows }
