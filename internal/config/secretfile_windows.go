//go:build windows

package config

import (
	"os"

	"golang.org/x/sys/windows"

	"sentinelgo/internal/winsec"
)

func createSecret(path string) (*os.File, error) { return winsec.CreateAdminOnly(path) }

func checkSecret(f *os.File) error { return winsec.CheckAdminOnly(windows.Handle(f.Fd())) }
