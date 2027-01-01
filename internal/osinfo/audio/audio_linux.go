package audio

import "sentinelgo/internal/osinfo/shared"

// runCommand is a variable so tests can make the command fail.
var runCommand = shared.RunCommand

func getAudioDevices() []shared.AudioDevice {
	dd := newAudioDeviceDeduper()

	if output, err := runCommand("lspci", "-nn"); err == nil {
		dd.add(parseLinuxLspciOutput(output))
	}

	if output, err := runCommand("cat", "/proc/asound/cards"); err == nil {
		dd.add(parseLinuxAsoundCards(output))
	}

	if output, err := runCommand("lsusb"); err == nil {
		dd.add(parseLinuxLsusbOutput(output))
	}

	return dd.devices
}
