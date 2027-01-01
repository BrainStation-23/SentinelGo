package battery

import "sentinelgo/internal/osinfo/shared"

// runCommand is a variable so tests can make ioreg fail.
var runCommand = shared.RunCommand

func getBatteries() []shared.Battery {
	out, err := runCommand("ioreg", "-rn", "AppleSmartBattery", "-a")
	if err != nil {
		return nil
	}
	bats, _ := parseMacBatteries(out)
	return bats
}
