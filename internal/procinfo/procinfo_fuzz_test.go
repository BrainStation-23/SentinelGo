package procinfo

// Fuzz target for the -version output parser.
//
// The seed corpus runs as an ordinary unit test under `go test ./...`.
// To fuzz: go test -run='^$' -fuzz='^FuzzExtractVersion$' -fuzztime=1m ./internal/procinfo/

import "testing"

func FuzzExtractVersion(f *testing.F) {
	for _, s := range []string{
		`SentinelGo version v2.1.5, build abc`,
		"sentinelgo version: v1.2.3\n",
		"version\nversion",
		"",
		" ",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		_ = extractVersionFromOutput(s)
	})
}
