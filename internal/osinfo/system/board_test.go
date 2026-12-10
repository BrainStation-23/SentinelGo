package system

import (
	"reflect"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

func TestParseWindowsBoardJSON(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want *shared.Board
	}{
		{"object", `{"Manufacturer":"Dell Inc.","Product":"0KWVT8","SerialNumber":"/5CG1234/CNFCW0012300AB/"}`,
			&shared.Board{Manufacturer: "Dell Inc.", Product: "0KWVT8", Serial: "/5CG1234/CNFCW0012300AB/"}},
		{"array: first board", `[{"Manufacturer":"ASUSTeK","Product":"PRIME B550","SerialNumber":"200123456789"},{"Manufacturer":"x","Product":"y","SerialNumber":"z"}]`,
			&shared.Board{Manufacturer: "ASUSTeK", Product: "PRIME B550", Serial: "200123456789"}},
		{"placeholder serial", `{"Manufacturer":"ASRock","Product":"B450M","SerialNumber":"To be filled by O.E.M."}`,
			&shared.Board{Manufacturer: "ASRock", Product: "B450M"}},
		{"all placeholders", `{"Manufacturer":"Default string","Product":"Default string","SerialNumber":"Default string"}`, nil},
		{"empty", "", nil},
		{"junk", "not json", nil},
		{"empty array", "[]", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseWindowsBoardJSON(c.in); !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}
