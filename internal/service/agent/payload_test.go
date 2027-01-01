package agent

import (
	"encoding/json"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// inventoryListKeys are the payload keys filled from collector slices (#387).
var inventoryListKeys = []string{
	"disks", "gpus", "network_adapters", "peripherals",
	"audio_devices", "printers", "display", "local_users", "batteries",
}

func marshalPayload(t *testing.T, si *shared.SystemInfo) map[string]json.RawMessage {
	t.Helper()
	b, err := json.Marshal(buildPayload(si))
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return m
}

// A collector that failed leaves a nil slice: the key must be left out,
// never sent as null, so the server keeps its last good value.
func TestBuildPayload_NilListsAreOmitted(t *testing.T) {
	m := marshalPayload(t, &shared.SystemInfo{Hostname: "h"})
	for _, k := range inventoryListKeys {
		if v, ok := m[k]; ok {
			t.Errorf("key %q sent as %s, want it left out", k, v)
		}
	}
}

// A collector that ran and found nothing still reports [].
func TestBuildPayload_EmptyListsAreSent(t *testing.T) {
	m := marshalPayload(t, &shared.SystemInfo{
		Hostname:        "h",
		Disks:           []shared.DiskDevice{},
		GPUs:            []shared.GPU{},
		NetworkAdapters: []shared.NetAdapter{},
		Peripherals:     []shared.PeripheralDevice{},
		AudioDevices:    []shared.AudioDevice{},
		Printers:        []shared.Printer{},
		Displays:        []shared.Display{},
		LocalUsers:      []shared.UserWithGroup{},
		Batteries:       []shared.Battery{},
	})
	for _, k := range inventoryListKeys {
		v, ok := m[k]
		if !ok {
			t.Errorf("key %q left out, want []", k)
			continue
		}
		if string(v) != "[]" {
			t.Errorf("key %q = %s, want []", k, v)
		}
	}
}

// serial_source and asset_tag are sent (#610); asset_tag even when empty,
// so the console can tell "no tag" from an older agent.
func TestBuildPayload_SerialSourceAndAssetTag(t *testing.T) {
	m := marshalPayload(t, &shared.SystemInfo{
		Hostname: "h", SerialNumber: "h", SerialSource: "hostname",
	})
	if string(m["serial_source"]) != `"hostname"` {
		t.Errorf("serial_source = %s, want \"hostname\"", m["serial_source"])
	}
	if v, ok := m["asset_tag"]; !ok || string(v) != `""` {
		t.Errorf("asset_tag = %s (present %v), want \"\"", v, ok)
	}
	m = marshalPayload(t, &shared.SystemInfo{
		Hostname: "h", SerialNumber: "5CG1", SerialSource: "bios", AssetTag: "IT-0042",
		Displays: []shared.Display{{SerialNumber: "ABCD", SerialSynthetic: true}, {SerialNumber: "CN01"}},
	})
	if string(m["serial_source"]) != `"bios"` || string(m["asset_tag"]) != `"IT-0042"` {
		t.Errorf("serial_source = %s, asset_tag = %s", m["serial_source"], m["asset_tag"])
	}
	var displays []map[string]any
	if err := json.Unmarshal(m["display"], &displays); err != nil {
		t.Fatal(err)
	}
	if displays[0]["serial_synthetic"] != true {
		t.Errorf("display[0].serial_synthetic = %v, want true", displays[0]["serial_synthetic"])
	}
	if _, ok := displays[1]["serial_synthetic"]; ok {
		t.Error("display[1] carries serial_synthetic, want it left out for a real serial")
	}
}

// board is sent when collected and left out otherwise (macOS) (#611).
func TestBuildPayload_Board(t *testing.T) {
	m := marshalPayload(t, &shared.SystemInfo{Hostname: "h"})
	if v, ok := m["board"]; ok {
		t.Errorf("board = %s, want it left out", v)
	}
	m = marshalPayload(t, &shared.SystemInfo{Hostname: "h", Board: &shared.Board{Manufacturer: "Dell Inc.", Product: "0KWVT8", Serial: "CN123"}})
	if string(m["board"]) != `{"manufacturer":"Dell Inc.","product":"0KWVT8","serial":"CN123"}` {
		t.Errorf("board = %s", m["board"])
	}
}

// fqdn, battery_condition and chassis_type are sent as "" when the device has
// none, so the console clears them, and left out when they couldn't be read,
// so a failed read never clears a good value (#722).
func TestBuildPayload_ClearableFields(t *testing.T) {
	keys := []string{"fqdn", "battery_condition", "chassis_type"}
	empty := shared.String("")
	m := marshalPayload(t, &shared.SystemInfo{Hostname: "h", FQDN: empty, BatteryCondition: empty, ChassisType: empty})
	for _, k := range keys {
		if v, ok := m[k]; !ok || string(v) != `""` {
			t.Errorf("%s = %s (present %v), want \"\"", k, v, ok)
		}
	}
	m = marshalPayload(t, &shared.SystemInfo{Hostname: "h"})
	for _, k := range keys {
		if v, ok := m[k]; ok {
			t.Errorf("unread %s sent as %s, want it left out", k, v)
		}
	}
}
