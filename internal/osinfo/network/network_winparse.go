package network

import (
	"encoding/json"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// Parser for windowsAdapterQuery. No OS suffix so it is tested everywhere;
// network_windows.go runs the query.

// windowsAdapter is what windowsAdapterQuery says about one adapter.
type windowsAdapter struct {
	description string
	speedMbps   int64 // 0 when unknown or disconnected
	dhcp        *bool // nil when it couldn't be read
}

type windowsAdapterRow struct {
	Index       int     `json:"Index"`
	Description string  `json:"Description"`
	Receive     float64 `json:"Receive"`
	Transmit    float64 `json:"Transmit"`
}

// parseWindowsAdapters reads windowsAdapterQuery's output into a map keyed by
// interface index; nil when it isn't the expected JSON.
func parseWindowsAdapters(out string) map[int]windowsAdapter {
	var raw struct {
		Adapters []windowsAdapterRow `json:"Adapters"`
		Legacy   []windowsAdapterRow `json:"Legacy"`
		Configs  []struct {
			Index int   `json:"Index"`
			DHCP  *bool `json:"DHCP"`
		} `json:"Configs"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &raw) != nil {
		return nil
	}
	adapters := map[int]windowsAdapter{}
	// Get-NetAdapter's rows come last, so they win over the fallback's.
	for _, r := range append(raw.Legacy, raw.Adapters...) {
		if r.Index <= 0 {
			continue
		}
		speed := bitsToMbps(r.Receive)
		if speed == 0 {
			speed = bitsToMbps(r.Transmit)
		}
		adapters[r.Index] = windowsAdapter{description: strings.TrimSpace(r.Description), speedMbps: speed}
	}
	for _, c := range raw.Configs {
		if c.Index <= 0 || c.DHCP == nil {
			continue
		}
		a := adapters[c.Index]
		a.dhcp = shared.Bool(*c.DHCP)
		adapters[c.Index] = a
	}
	return adapters
}

// bitsToMbps converts a speed in bits per second to Mbps. Windows reports an
// unknown speed as the largest signed or unsigned 64-bit number, so anything
// over 100 Tbps is unknown (0).
func bitsToMbps(bps float64) int64 {
	const maxBps = 1e14
	if !(bps > 0 && bps <= maxBps) {
		return 0
	}
	return int64(bps / 1e6)
}
