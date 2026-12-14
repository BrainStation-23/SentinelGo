package security

import "testing"

// #655: policy on / explicitly off / absent × credential found / none /
// unreadable.
func TestWindowsHelloStatus(t *testing.T) {
	cases := []struct {
		name                    string
		policyEnabled, passport int
		credFound, credReadable bool
		want                    string
	}{
		{"policy Enabled=1", 1, -1, false, true, "Enabled"},
		{"policy PassportForWork=1", -1, 1, false, false, "Enabled"},
		{"no policy, user PIN", -1, -1, true, true, "Enabled"},
		{"no policy, no PIN", -1, -1, false, true, "Disabled"},
		{"no policy, provider unreadable", -1, -1, false, false, "Unknown"},
		{"policy Enabled=0 wins over a PIN", 0, -1, true, true, "Disabled"},
		{"policy Enabled=0, unreadable", 0, -1, false, false, "Disabled"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := windowsHelloStatus(c.policyEnabled, c.passport, c.credFound, c.credReadable); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestIsUserSID(t *testing.T) {
	for sid, want := range map[string]bool{
		"S-1-5-21-3841150089-2508596748-4152582643-1001": true,
		"S-1-12-1-111-222-333-444":                       true,
		"S-1-5-18":                                       false,
		"S-1-5-21-1-2-3-1001_Classes":                    true, // never a provider subkey; prefix is enough
		"":                                               false,
	} {
		if got := isUserSID(sid); got != want {
			t.Errorf("isUserSID(%q) = %v, want %v", sid, got, want)
		}
	}
}

// The live read on the build host, logged so a run on a PC with a Hello
// PIN shows the credential is found.
func TestCollectWindowsHello_Live(t *testing.T) {
	found, readable := helloCredentialPresent()
	t.Logf("credential found=%v readable=%v status=%s", found, readable, collectWindowsHello())
}
