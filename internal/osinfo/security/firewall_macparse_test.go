package security

import (
	"strings"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

// Output of socketfilterfw on macOS 27.
const alfListFixture = `Total number of apps = 5 
1 : /System/Library/CoreServices/AirPlay Receiver.app/Contents/MacOS/AirPlay Receiver 
             (Allow incoming connections)
2 : /Applications/Google Chrome.app 
             (Allow incoming connections)
3 : /usr/libexec/rapportd 
             (Allow incoming connections)
4 : /Applications/Blocked.app 
             (Block incoming connections)
5 : /opt/odd 
             (Something else)
`

func TestALFCheck(t *testing.T) {
	apps, ok := parseALFApps(alfListFixture)
	if !ok || len(apps) != 5 {
		t.Fatalf("parsed %d apps, ok %v", len(apps), ok)
	}
	signers := map[string]codeSigner{"/usr/libexec/sharingd": signerApple, "/Applications/New.app/Contents/MacOS/New": signerDownloaded}
	base := alfState{known: true, enabled: true, apps: apps, listed: true, allowBuiltIn: true, allowDownloaded: true,
		signedBy: func(p string) codeSigner { return signers[p] }}
	const perApp = "unknown per_app_firewall"
	cases := []struct {
		name, program string
		change        func(*alfState)
		want          string
	}{
		{"listed by path", "/usr/libexec/rapportd", nil, allowedAny},
		{"bundle listed by its program", "/System/Library/CoreServices/AirPlay Receiver.app/Contents/MacOS/AirPlay Receiver", nil, allowedAny},
		{"listed by bundle", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", nil, allowedAny},
		{"blocked bundle", "/Applications/Blocked.app/Contents/MacOS/Blocked", nil, blocked},
		{"another program in a listed bundle", "/Applications/Blocked.app/Contents/MacOS/tool", nil, perApp},
		{"unrecognised state", "/opt/odd", nil, perApp},
		{"built-in signed", "/usr/libexec/sharingd", nil, allowedAny},
		{"built-in signed, not let in automatically", "/usr/libexec/sharingd", func(a *alfState) { a.allowBuiltIn = false }, perApp},
		{"downloaded signed", "/Applications/New.app/Contents/MacOS/New", nil, allowedAny},
		{"downloaded signed, not let in automatically", "/Applications/New.app/Contents/MacOS/New", func(a *alfState) { a.allowDownloaded = false }, perApp},
		{"unsigned", "/opt/server", nil, perApp},
		{"launchd", launchd, nil, perApp},
		{"no path", "", nil, perApp},
		{"list unreadable", "/usr/libexec/rapportd", func(a *alfState) { a.listed = false }, perApp},
		{"off", "/opt/server", func(a *alfState) { a.enabled = false }, "disabled any"},
		{"block all", "/usr/libexec/rapportd", func(a *alfState) { a.blockAll = true }, blocked},
		{"state unknown", "/usr/libexec/rapportd", func(a *alfState) { a.known = false }, "unknown rules_unreadable"},
	}
	for _, c := range cases {
		a := base
		if c.change != nil {
			c.change(&a)
		}
		r := a.check(c.program)
		if got := verdictText(&r); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if _, ok := parseALFApps("The application is not part of the firewall"); ok {
		t.Error("other output taken for a listing")
	}
	twice, _ := parseALFApps("Total number of apps = 2\n1 : /a \n (Allow incoming connections)\n2 : /a \n (Block incoming connections)\n")
	if twice["/a"] != firewallUnknown {
		t.Errorf("conflicting entries: %q", twice["/a"])
	}
	for out, want := range map[string][2]bool{
		"Automatically allow built-in signed software ENABLED.\nAutomatically allow downloaded signed software DISABLED.":   {true, false},
		"Automatically allow signed built-in software DISABLED. \nAutomatically allow downloaded signed software ENABLED. ": {false, true},
		"usage": {false, false},
	} {
		if b, d := parseALFAllowSigned(out); b != want[0] || d != want[1] {
			t.Errorf("%q: %v, %v", out, b, d)
		}
	}
}

// fakePF answers pfctl from a map of anchor → rules. The key "nat" holds the
// main NAT rules, and "a/" the names under anchor a.
func fakePF(rules map[string]string) pfReader {
	return func(args ...string) (string, bool) {
		all := strings.Join(args, " ")
		if all == "-s info" {
			return "Status: Enabled for 0 days 00:00:09           Debug: Urgent\n", true
		}
		if all == "-v -s Interfaces" {
			return rules["skip"], rules["skip"] != "FAIL"
		}
		anchor := ""
		if len(args) > 1 && args[0] == "-a" {
			anchor, args = args[1], args[2:]
		}
		key := map[string]string{"-sr": anchor, "-sA": anchor + "/", "-sn": "nat " + anchor}[args[0]]
		out, ok := rules[key]
		return out, ok || args[0] == "-sn"
	}
}

func TestPFVerdicts(t *testing.T) {
	cases := []struct {
		name   string
		rules  map[string]string
		v4, v6 string // tcp/22
	}{
		{"no rules", map[string]string{"": ""}, "disabled any", "disabled any"},
		{"only Apple's empty anchors", map[string]string{"": "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n", "com.apple/": "  com.apple/200.AirDrop\n  com.apple/250.ApplicationFirewall\n",
			"com.apple/200.AirDrop": "", "com.apple/250.ApplicationFirewall": ""}, "disabled any", "disabled any"},
		{"block all", map[string]string{"": "block drop in all\n"}, blocked, blocked},
		{"last match wins", map[string]string{"": "block drop in all\npass in proto tcp from any to any port = 22 flags S/SA keep state\n"}, allowedAny, allowedAny},
		{"by name", map[string]string{"": "block drop in all\npass in proto tcp from any to any port = ssh flags S/SA keep state\n"}, allowedAny, allowedAny},
		{"quick wins", map[string]string{"": "block drop in quick proto tcp from any to any port = 22\npass in all flags S/SA keep state\n"}, blocked, blocked},
		{"another port", map[string]string{"": "block drop in all\npass in proto tcp from any to any port 5900:5910 flags S/SA keep state\n"}, blocked, blocked},
		{"between ports", map[string]string{"": "block drop in all\npass in proto tcp from any to any port 20 >< 30 flags S/SA\n"}, allowedAny, allowedAny},
		{"families differ", map[string]string{"": "block drop in all\npass in inet proto tcp from any to any port = 22 flags S/SA keep state\n"}, allowedAny, blocked},
		{"one source", map[string]string{"": "block drop in inet all\npass in inet proto tcp from 10.0.0.0/8 to any port = 22 flags S/SA keep state\n"}, "allowed specific 10.0.0.0/8", allowedAny},
		{"not one source", map[string]string{"": "block drop in inet from ! 10.0.0.0/8 to any\n"}, "allowed specific 10.0.0.0/8", allowedAny},
		{"table", map[string]string{"": "block drop in all\npass in from <trusted> to any flags S/SA keep state\n"}, unsupported, unsupported},
		{"a table that's overridden", map[string]string{"": "pass in from <trusted> to any flags S/SA keep state\nblock drop in all\n"}, blocked, blocked},
		{"an interface", map[string]string{"": "block drop in on eth0 all\n"}, "allowed specific 172.17.0.0/16", "allowed specific fd00:17::/64"},
		{"every interface of a kind", map[string]string{"": "block drop in all\npass in on eth proto tcp all\n"}, allowedAny, allowedAny},
		{"outbound only", map[string]string{"": "block drop out all\nblock drop in proto udp all\n"}, allowedAny, allowedAny},
		{"anchor", map[string]string{"": "anchor \"mdm\" all\n", "mdm": "block drop in quick all\n"}, blocked, blocked},
		{"anchor for one family", map[string]string{"": "anchor \"mdm\" inet all\n", "mdm": "block drop in all\n"}, blocked, allowedAny},
		{"nested anchor", map[string]string{"": "anchor \"mdm\" all\n", "mdm": "anchor \"deep\" all\n", "mdm/deep": "block drop in all\n"}, blocked, blocked},
		{"unreadable anchor", map[string]string{"": "block drop in all\nanchor \"mdm\" all\n"}, unsupported, unsupported},
		{"unreadable anchor after a quick rule", map[string]string{"": "block drop in quick all\nanchor \"mdm\" all\n"}, blocked, blocked},
		{"connection limit", map[string]string{"": "block drop in all\npass in proto tcp all flags S/SA keep state (source-track rule, max-src-conn 5)\n"}, unsupported, unsupported},
		{"by user", map[string]string{"": "block drop in all\npass in proto tcp all user = 501 flags S/SA keep state\n"}, unsupported, unsupported},
		{"redirected ports", map[string]string{"": "block drop in all\n", "nat ": "rdr pass on en0 inet proto tcp from any to any port = 80 -> 127.0.0.1 port 8080\n"}, unsupported, unsupported},
		// What a quick rule decided for some connections, or may have decided,
		// stands whatever comes after it.
		{"quick pass from a table, then block", map[string]string{"": "pass in quick proto tcp from <trusted> to any port = 22 flags S/SA keep state\nblock drop in all\n"}, unsupported, unsupported},
		{"quick pass from a source port, then block", map[string]string{"": "pass in quick proto tcp from any port = 5000 to any port = 22 flags S/SA keep state\nblock drop in all\n"}, allowedAny, allowedAny},
		{"quick block from a table, then pass", map[string]string{"": "block drop in quick proto tcp from <bad> to any port = 22\npass in all flags S/SA keep state\n"}, unsupported, unsupported},
		{"quick block from a table, then block", map[string]string{"": "block drop in quick proto tcp from <bad> to any port = 22\nblock drop in all\n"}, blocked, blocked},
		{"quick block, then quick pass from a source port", map[string]string{"": "block drop in quick from <bad> to any\npass in quick proto tcp from any port = 5000 to any port = 22 flags S/SA\nblock drop in all\n"}, unsupported, unsupported},
		{"quick pass from a table on another port", map[string]string{"": "pass in quick proto tcp from <trusted> to any port = 23 flags S/SA\nblock drop in all\n"}, blocked, blocked},
		{"quick pass from a table for one source", map[string]string{"": "pass in quick inet proto tcp from 10.0.0.0/8 to <servers> port = 22 flags S/SA\nblock drop in all\n"}, unsupported, blocked},
		{"quick rule in an anchor", map[string]string{"": "anchor \"mdm\" all\nblock drop in all\n", "mdm": "pass in quick from <trusted> to any flags S/SA\n"}, unsupported, unsupported},
		{"quick rule in an anchor for a table", map[string]string{"": "anchor \"mdm\" from <trusted> to any\nblock drop in all\n", "mdm": "pass in quick all flags S/SA\n"}, unsupported, unsupported},
		{"no quick rule in an anchor for a table", map[string]string{"": "anchor \"mdm\" from <trusted> to any\nblock drop in all\n", "mdm": "pass in all flags S/SA\n"}, blocked, blocked},
		{"quick anchor for a table", map[string]string{"": "anchor \"mdm\" quick from <trusted> to any\nblock drop in all\n", "mdm": "pass in all flags S/SA\n"}, unsupported, unsupported},
		{"quick anchor", map[string]string{"": "anchor \"mdm\" quick all\nblock drop in all\n", "mdm": "pass in proto tcp from any to any port = 22 flags S/SA\n"}, allowedAny, allowedAny},
		{"quick anchor where nothing matches", map[string]string{"": "block drop in all\nanchor \"mdm\" quick all\npass in proto tcp from any to any port = 22 flags S/SA\n", "mdm": "pass in proto tcp from any to any port = 80 flags S/SA\n"}, allowedAny, allowedAny},
		{"quick anchor with a rule from a table", map[string]string{"": "anchor \"mdm\" quick all\nblock drop in all\n", "mdm": "pass in from <trusted> to any flags S/SA\n"}, unsupported, unsupported},
		{"quick anchor, match in a nested one", map[string]string{"": "anchor \"mdm\" quick all\nblock drop in all\n", "mdm": "anchor \"deep\" all\n", "mdm/deep": "pass in all flags S/SA\n"}, allowedAny, allowedAny},
		{"unreadable anchor, then block", map[string]string{"": "anchor \"mdm\" all\nblock drop in all\n"}, unsupported, unsupported},
		{"skipped interface", map[string]string{"": "block drop in all\n", "skip": "eth\neth0 (skip)\nlo0 (skip)\n"}, allowedAny, allowedAny},
		{"only loopback skipped", map[string]string{"": "block drop in all\n", "skip": "eth0\nlo0 (skip)\n"}, blocked, blocked},
		{"skipped interfaces unreadable", map[string]string{"": "block drop in all\n", "skip": "FAIL"}, unsupported, unsupported},
		{"rules unreadable", map[string]string{}, "unknown rules_unreadable", "unknown rules_unreadable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := readPF(fakePF(c.rules), testRuleHost())
			r := byFamily(nil, st.check)(shared.ListeningPort{Protocol: "tcp", Port: 22, Address: "::"})
			if v4, v6 := verdictText(r.v4), verdictText(r.v6); v4 != c.v4 || v6 != c.v6 {
				t.Errorf("got %q, %q; want %q, %q", v4, v6, c.v4, c.v6)
			}
		})
	}
	off := readPF(func(...string) (string, bool) { return "Status: Disabled", true }, testRuleHost())
	if r := off.check(shared.ListeningPort{Protocol: "tcp", Port: 22}, 4); r.verdict != firewallDisabled {
		t.Errorf("pf off: %q", r.verdict)
	}
	// An anchor that contains itself ends.
	loop := readPF(fakePF(map[string]string{"": "anchor \"/a\" all\n", "a": "anchor \"/a\" all\n"}), testRuleHost())
	if r := loop.check(shared.ListeningPort{Protocol: "tcp", Port: 22}, 4); r.verdict != firewallUnknown {
		t.Errorf("anchor loop: %q", r.verdict)
	}
}

func TestMacFirewall_Combined(t *testing.T) {
	const program = "/usr/libexec/x"
	alf := func(state string) alfState {
		return alfState{known: true, enabled: state != firewallDisabled, listed: true, apps: map[string]string{program: state}}
	}
	pf := func(rules string) pfState { return readPF(fakePF(map[string]string{"": rules}), testRuleHost()) }
	const open, oneSource, closed = "", "block drop in inet from ! 10.0.0.0/8 to any\n", "block drop in all\n"
	cases := []struct {
		name string
		fw   macFirewall
		want string
	}{
		{"both off", macFirewall{alf: alf(firewallDisabled), pf: pf(open)}, "disabled any"},
		{"allowed, no pf rules", macFirewall{alf: alf(firewallAllowed), pf: pf(open)}, allowedAny},
		{"allowed, pf limits", macFirewall{alf: alf(firewallAllowed), pf: pf(oneSource)}, "allowed specific 10.0.0.0/8"},
		{"allowed, pf blocks", macFirewall{alf: alf(firewallAllowed), pf: pf(closed)}, blocked},
		{"off, pf blocks", macFirewall{alf: alf(firewallDisabled), pf: pf(closed)}, blocked},
		{"off, pf limits", macFirewall{alf: alf(firewallDisabled), pf: pf(oneSource)}, "allowed specific 10.0.0.0/8"},
		{"blocked, pf unreadable", macFirewall{alf: alf(firewallBlocked)}, blocked},
		{"allowed, pf unreadable", macFirewall{alf: alf(firewallAllowed)}, "unknown rules_unreadable"},
		{"unknown app, pf limits", macFirewall{alf: alf(firewallUnknown), pf: pf(oneSource)}, "unknown per_app_firewall"},
		{"allowed, another vendor's filter", macFirewall{alf: alf(firewallAllowed), pf: pf(open), otherFilter: true}, "unknown third_party_firewall"},
		{"off, another vendor's filter", macFirewall{alf: alf(firewallDisabled), pf: pf(open), otherFilter: true}, "unknown third_party_firewall"},
	}
	for _, c := range cases {
		r := c.fw.check(shared.ListeningPort{Protocol: "tcp", Port: 22, Address: "0.0.0.0", ProcessPath: program}, 4)
		if got := verdictText(&r); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func FuzzALFApps(f *testing.F) {
	f.Add(alfListFixture, "Automatically allow built-in signed software ENABLED.", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
	f.Add("Total number of apps = 1\n1 : /\n(block incoming connections)", "", "/Contents/MacOS/")
	f.Fuzz(func(t *testing.T, list, signed, program string) {
		a := alfState{known: true, enabled: true}
		a.apps, a.listed = parseALFApps(list)
		a.allowBuiltIn, a.allowDownloaded = parseALFAllowSigned(signed)
		if r := a.check(program); r.verdict == "" {
			t.Error("no verdict")
		}
	})
}

func FuzzPFRules(f *testing.F) {
	f.Add("block drop in quick on en0 inet proto tcp from any to any port = 22\n", "rdr pass on en0 all\n")
	f.Add("anchor \"/*\" all\npass in proto tcp from ! <t> port 1:2 to (en0) port != 5 flags S/SA keep state (max 5)\nblock return in from no-route to any\n", "")
	f.Fuzz(func(t *testing.T, rules, nat string) {
		st := readPF(fakePF(map[string]string{"": rules, "a": rules, "/": "a", "nat ": nat}), testRuleHost())
		for _, family := range []int{4, 6} {
			if r := st.check(shared.ListeningPort{Protocol: "tcp", Port: 22, Address: "::"}, family); r.verdict == "" {
				t.Error("no verdict")
			}
		}
	})
}
