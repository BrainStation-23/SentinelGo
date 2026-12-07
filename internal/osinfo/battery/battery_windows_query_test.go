package battery

import "testing"

// The query runs on this machine: a battery list, or [] on one without a
// battery (a desktop, a CI runner), never a failure (nil).
func TestGetBatteries_QueryRuns(t *testing.T) {
	if bats := getBatteries(); bats == nil {
		t.Fatal("the battery query failed on this machine")
	}
}
