//go:build !windows && !linux && !darwin

package battery

import "sentinelgo/internal/osinfo/shared"

func getBatteries() []shared.Battery { return nil }
