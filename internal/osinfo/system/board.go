package system

import (
	"encoding/json"
	"strings"

	"sentinelgo/internal/osinfo/shared"
)

// GetBoard returns the motherboard's manufacturer, product and serial
// (#611), or nil where there is none to read (macOS) or reading failed.
func GetBoard() *shared.Board { return getBoard() }

// newBoard builds a Board with placeholders cleared, or nil when nothing
// real is left.
func newBoard(manufacturer, product, serial string) *shared.Board {
	b := &shared.Board{
		Manufacturer: cleanIdentifier(manufacturer),
		Product:      cleanIdentifier(product),
		Serial:       cleanIdentifier(serial),
	}
	if b.Manufacturer == "" && b.Product == "" && b.Serial == "" {
		return nil
	}
	return b
}

// parseWindowsBoardJSON reads `Get-CimInstance Win32_BaseBoard | Select
// Manufacturer,Product,SerialNumber | ConvertTo-Json`: one object, or an
// array when WMI reports several boards (the first is the main board).
func parseWindowsBoardJSON(out string) *shared.Board {
	out = strings.TrimSpace(out)
	if out == "" {
		return nil
	}
	type board struct {
		Manufacturer string `json:"Manufacturer"`
		Product      string `json:"Product"`
		SerialNumber string `json:"SerialNumber"`
	}
	var one board
	if strings.HasPrefix(out, "[") {
		var many []board
		if json.Unmarshal([]byte(out), &many) != nil || len(many) == 0 {
			return nil
		}
		one = many[0]
	} else if json.Unmarshal([]byte(out), &one) != nil {
		return nil
	}
	return newBoard(one.Manufacturer, one.Product, one.SerialNumber)
}
