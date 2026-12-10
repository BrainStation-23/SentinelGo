package battery

import "sentinelgo/internal/osinfo/shared"

// windowsBatteryQuery joins the root\wmi battery classes by InstanceName.
// A machine without a battery has no BatteryStaticData (NotSupported, or
// no such class), which gives []. Any other failure exits 1, so the
// collector omits the field instead of reporting no batteries.
// -InputObject keeps a single battery an array.
const windowsBatteryQuery = `$s=@(); try { $s=@(Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction Stop) }` +
	` catch { if ($_.Exception.NativeErrorCode -notin 'NotSupported','InvalidClass','NotFound') { exit 1 } };` +
	`$f=@(Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue);` +
	`$c=@(Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount -ErrorAction SilentlyContinue);` +
	`ConvertTo-Json -Compress -InputObject @($s | ForEach-Object { $i=$_.InstanceName;` +
	`[PSCustomObject]@{ManufactureName=''+$_.ManufactureName;SerialNumber=''+$_.SerialNumber;` +
	`Chemistry=[int64]$_.Chemistry;Capabilities=[int64]$_.Capabilities;DesignedCapacity=[int64]$_.DesignedCapacity;` +
	`FullChargedCapacity=[int64](@($f | Where-Object {$_.InstanceName -eq $i})[0].FullChargedCapacity);` +
	`CycleCount=[int64](@($c | Where-Object {$_.InstanceName -eq $i})[0].CycleCount)} })`

func getBatteries() []shared.Battery {
	out, err := shared.RunPowerShell(windowsBatteryQuery)
	if err != nil {
		return nil
	}
	bats, _ := parseWindowsBatteries(out)
	return bats
}
