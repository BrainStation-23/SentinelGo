package battery

import "sentinelgo/internal/osinfo/shared"

// powerSupplyRoot is where the kernel lists power supplies; a variable for tests.
var powerSupplyRoot = "/sys/class/power_supply"

func getBatteries() []shared.Battery {
	bats, _ := readLinuxBatteries(powerSupplyRoot)
	return bats
}
