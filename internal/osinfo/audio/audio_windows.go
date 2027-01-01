package audio

import "sentinelgo/internal/osinfo/shared"

// runPowerShell is a variable so tests can make the command fail.
var runPowerShell = shared.RunPowerShell

func getAudioDevices() []shared.AudioDevice {
	dd := newAudioDeviceDeduper()

	if output, err := runPowerShell(
		"Get-PnpDevice | Where-Object {$_.Class -eq 'AudioEndpoint'} | Select-Object FriendlyName, Manufacturer | ConvertTo-Json"); err == nil {
		dd.add(parseWindowsPnpJSON(output))
	}

	if output, err := runPowerShell(
		"Get-WmiObject Win32_SoundDevice | Select-Object Name, Manufacturer | ConvertTo-Json"); err == nil {
		dd.add(parseWindowsWmiJSON(output))
	}

	return dd.devices
}
