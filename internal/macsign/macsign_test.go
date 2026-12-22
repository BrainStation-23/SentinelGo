package macsign

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHasAuthority(t *testing.T) {
	tests := []struct {
		name string
		out  string
		want bool
	}{
		{
			name: "internal CA signature",
			out: `Executable=/opt/sentinelgo/sentinelgo
Identifier=com.brainstation-23.sentinelgo
Format=Mach-O thin (arm64)
CodeDirectory v=20500 size=51234 flags=0x10000(runtime) hashes=1590+2 location=embedded
Signature size=1683
Authority=SentinelGo Code Signing
Authority=SentinelGo Internal Root CA
Signed Time=14 Nov 2026 at 10:00:00
Info.plist=not bound
TeamIdentifier=not set
`,
			want: true,
		},
		{
			name: "Developer ID signature",
			out: `Identifier=com.brainstation-23.sentinelgo
Authority=Developer ID Application: Example Ltd (ABCDE12345)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=ABCDE12345
`,
			want: true,
		},
		{
			name: "ad-hoc signature",
			out: `Executable=/opt/sentinelgo/sentinelgo
Identifier=sentinelgo-darwin-arm64
CodeDirectory v=20400 size=50000 flags=0x2(adhoc) hashes=1560+2 location=embedded
Signature=adhoc
TeamIdentifier=not set
`,
			want: false,
		},
		{
			name: "Go linker signature",
			out: `Identifier=a.out
CodeDirectory v=20400 size=50000 flags=0x20002(adhoc,linker-signed) hashes=1560+0 location=embedded
Signature=adhoc
`,
			want: false,
		},
		{
			name: "unsigned",
			out:  "/opt/sentinelgo/sentinelgo: code object is not signed at all\n",
			want: false,
		},
		{name: "no output", out: "", want: false},
		{
			name: "Authority inside another value is not a signer",
			out:  "Executable=/tmp/Authority=x\nSignature=adhoc\n",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasAuthority(tt.out); got != tt.want {
				t.Errorf("hasAuthority() = %v, want %v", got, tt.want)
			}
		})
	}
}

// fakeTools records the tools PrepareBinary runs; signed says whether
// codesign reports a certificate signature.
func fakeTools(t *testing.T, signed bool) *[]string {
	t.Helper()
	var ran []string
	prev := run
	run = func(name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if name == "codesign" && len(args) > 0 && args[0] == "-dv" && signed {
			return []byte("Authority=Developer ID Application: Brain Station-23 (MG2L3YQ533)\n"), nil
		}
		return nil, nil
	}
	t.Cleanup(func() { run = prev })
	return &ran
}

// A bare binary without a certificate signature is signed ad-hoc; one with
// a certificate signature keeps it.
func TestPrepareBinary_Bare(t *testing.T) {
	ran := fakeTools(t, false)
	if PrepareBinary("/opt/sentinelgo/sentinelgo") {
		t.Error("kept a signature it doesn't have")
	}
	if !slices.Contains(*ran, "codesign --force --sign - /opt/sentinelgo/sentinelgo") {
		t.Errorf("no ad-hoc signature: %q", *ran)
	}

	ran = fakeTools(t, true)
	if !PrepareBinary("/opt/sentinelgo/sentinelgo") {
		t.Error("didn't keep the certificate signature")
	}
	for _, r := range *ran {
		if strings.HasPrefix(r, "codesign --force") {
			t.Errorf("re-signed a certificate-signed binary: %q", r)
		}
	}
}

// A binary in the bundle is never re-signed, even when its signature looks
// missing: that would strip the Endpoint Security entitlement (#693).
func TestPrepareBinary_Bundle(t *testing.T) {
	for _, signed := range []bool{true, false} {
		ran := fakeTools(t, signed)
		kept := PrepareBinary("/opt/sentinelgo/SentinelGo.app/Contents/MacOS/sentinelgo")
		if kept != signed {
			t.Errorf("signed %v: kept = %v", signed, kept)
		}
		for _, r := range *ran {
			if strings.HasPrefix(r, "codesign --force") {
				t.Errorf("re-signed inside the bundle: %q", r)
			}
		}
		cmds := make([]string, len(*ran))
		for i, r := range *ran {
			cmds[i] = filepath.ToSlash(r)
		}
		if !slices.Contains(cmds, "xattr -dr com.apple.quarantine /opt/sentinelgo/SentinelGo.app") ||
			!slices.Contains(cmds, "codesign -dv --verbose=2 /opt/sentinelgo/SentinelGo.app") {
			t.Errorf("didn't treat the bundle as a whole: %q", *ran)
		}
	}
}
