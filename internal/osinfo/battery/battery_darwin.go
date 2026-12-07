package battery

import "sentinelgo/internal/osinfo/shared"

func getBatteries() []shared.Battery {
	out, err := shared.RunCommand("ioreg", "-rn", "AppleSmartBattery", "-a")
	if err != nil {
		return nil
	}
	bats, _ := parseMacBatteries(out)
	return bats
}
