package battery

import "sentinelgo/internal/osinfo/shared"

// windowsBatteryQuery reads the root\wmi battery classes and Win32_Battery,
// each on its own: a class that can't be read (access denied, say) is null
// and the others still count (#727). A machine without a battery has no
// instances of them (NotSupported, or no such class), which is [].
const windowsBatteryQuery = `$r=[ordered]@{};` +
	`foreach ($c in @(` +
	`@('Static','root\wmi','BatteryStaticData',@('InstanceName','ManufactureName','SerialNumber','Chemistry','Capabilities','DesignedCapacity')),` +
	`@('Full','root\wmi','BatteryFullChargedCapacity',@('InstanceName','FullChargedCapacity')),` +
	`@('Cycles','root\wmi','BatteryCycleCount',@('InstanceName','CycleCount')),` +
	`@('Win32','root\cimv2','Win32_Battery',@('Chemistry','DesignCapacity','FullChargeCapacity')))) {` +
	`try { $r[$c[0]]=@(Get-CimInstance -Namespace $c[1] -ClassName $c[2] -ErrorAction Stop | Select-Object -Property $c[3]) }` +
	` catch { if ($_.Exception.NativeErrorCode -in 'NotSupported','InvalidClass','NotFound') { $r[$c[0]]=@() } else { $r[$c[0]]=$null } } };` +
	`ConvertTo-Json -Compress -Depth 4 -InputObject $r`

// runPowerShell is a variable so tests can make the query fail.
var runPowerShell = shared.RunPowerShell

func getBatteries() []shared.Battery {
	out, err := runPowerShell(windowsBatteryQuery)
	if err != nil {
		return nil
	}
	bats, _ := parseWindowsBatteries(out)
	return bats
}
