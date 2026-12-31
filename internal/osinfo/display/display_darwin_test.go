package display

import (
	"errors"
	"testing"
)

func TestGetDisplays_Integration(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in -short mode")
	}

	displays := getDisplays()
	for i, d := range displays {
		if d.Description == "" {
			t.Errorf("display[%d] has empty Description", i)
		}
		if d.Model == "" {
			t.Errorf("display[%d] %q has empty Model", i, d.Description)
		}
		t.Logf("display[%d]: desc=%q mfr=%q model=%q serial=%q size=%.1f\" refresh=%.2fHz conn=%q res=%q year=%d type=%v",
			i, d.Description, d.Manufacturer, d.Model, d.SerialNumber,
			d.Size, d.RefreshRate, d.ConnectionType, d.Resolution, d.Year, d.MonitorType)
	}
	t.Logf("total displays: %d", len(displays))
}

func TestGetDisplays_CommandFails(t *testing.T) {
	orig := displayRunCommand
	t.Cleanup(func() { displayRunCommand = orig })
	displayRunCommand = func(string, ...string) (string, error) { return "", errors.New("command failed") }
	if displays := getDisplays(); len(displays) != 0 {
		t.Errorf("got %+v, want none", displays)
	}
}

func TestGetDisplays_Stubbed(t *testing.T) {
	orig := displayRunCommand
	t.Cleanup(func() { displayRunCommand = orig })
	displayRunCommand = func(string, ...string) (string, error) {
		return `{"SPDisplaysDataType":[{"_name":"Apple M2","spdisplays_ndrvs":[` +
			`{"_name":"Color LCD","_spdisplays_pixels":"3024 x 1964","_spdisplays_resolution":"1512 x 982 @ 120.00Hz"},` +
			`{"_name":"DELL U2722D","_spdisplays_pixels":"2560 x 1440"}]},"junk"]}`, nil
	}
	d := getDisplays()
	if len(d) != 2 || d[0].Resolution != "3024x1964" || d[0].RefreshRate != 120 || d[1].Resolution != "2560x1440" {
		t.Errorf("got %+v", d)
	}
}
