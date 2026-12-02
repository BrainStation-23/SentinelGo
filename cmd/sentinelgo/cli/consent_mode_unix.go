//go:build !windows

package cli

import "os"

func processElevated() bool { return os.Geteuid() == 0 }
