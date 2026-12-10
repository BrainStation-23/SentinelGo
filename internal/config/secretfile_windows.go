//go:build windows

package config

import (
	"os"

	"golang.org/x/sys/windows"

	"sentinelgo/internal/winsec"
)

func createSecret(path string) (*os.File, error) { return winsec.CreateAdminOnly(path) }

func checkSecret(f *os.File) error { return winsec.CheckAdminOnly(windows.Handle(f.Fd())) }

// syncDir does nothing: NTFS journals the rename (MoveFileEx), and a
// directory can't be flushed through os.File on Windows.
func syncDir(string) error { return nil }
