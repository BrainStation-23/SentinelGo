//go:build !windows && !darwin && !linux

package tray

func run(<-chan State, func()) error { return ErrUnsupported }
