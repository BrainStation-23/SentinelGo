//go:build !windows && !linux && !darwin

package seal

func sealPlatform([]byte) (Backend, []byte, error) { return Plain, nil, errUnavailable }

func openPlatform(b Backend, _ []byte) ([]byte, error) { return nil, errOtherOS(b) }
