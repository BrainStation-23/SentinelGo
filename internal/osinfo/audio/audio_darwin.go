package audio

import "sentinelgo/internal/osinfo/shared"

// runCommand is a variable so tests can make the command fail.
var runCommand = shared.RunCommand

func getAudioDevices() []shared.AudioDevice {
	dd := newAudioDeviceDeduper()

	if output, err := runCommand("system_profiler", "SPAudioDataType"); err == nil {
		dd.add(parseDarwinAudioOutput(output))
	}

	return dd.devices
}
