//go:build !windows

package procinfo

import "github.com/shirou/gopsutil/v4/process"

// ownerAllowed reports whether p runs as root, as the agent service does on
// Linux and macOS. A process whose owner can't be read is not the agent.
func ownerAllowed(p *process.Process) bool {
	uids, err := p.Uids()
	if err != nil || len(uids) == 0 {
		return false
	}
	for _, uid := range uids[:min(len(uids), 2)] { // real and effective
		if uid != 0 {
			return false
		}
	}
	return true
}
