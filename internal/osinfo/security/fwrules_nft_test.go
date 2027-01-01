package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentinelgo/internal/osinfo/shared"
)

func savedFile(t testing.TB, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "firewall", name)) // #nosec G304 -- test data
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestSavedRuleSets runs the evaluator on rules saved from real hosts:
// Ubuntu 26.04 with ufw, Debian 13 with its own iptables rules, AlmaLinux 9
// with firewalld and with the iptables service, and Docker 29.10 with a
// default deny.
func TestSavedRuleSets(t *testing.T) {
	type want struct {
		port   uint16
		v4, v6 string
	}
	cases := []struct {
		name  string
		files map[string]string
		want  []want
	}{
		{"ubuntu", map[string]string{"iptables-save": "ubuntu-v4.save", "ip6tables-save": "ubuntu-v6.save"}, []want{
			{22, allowedAny, allowedAny}, {5432, "allowed specific 10.0.0.0/8", blocked}, {2222, unsupported, unsupported}, {3306, blocked, blocked},
		}},
		{"debian", map[string]string{"iptables-save": "debian-v4.save", "ip6tables-save": "debian-v6.save", "nft -j list ruleset": "debian-nft.json"}, []want{
			{22, allowedAny, allowedAny}, {6379, "allowed specific 10.0.0.0/8", blocked}, {80, blocked, blocked},
		}},
		{"rhel firewalld", map[string]string{"nft -j list ruleset": "rhel-nft.json"}, []want{
			{22, allowedAny, allowedAny}, {8443, allowedAny, allowedAny}, {5432, "allowed specific 10.0.0.0/8", blocked}, {3306, blocked, blocked},
		}},
		{"rhel iptables service", map[string]string{"iptables-save": "rhel-svc-v4.save", "ip6tables-save": "rhel-svc-v6.save"}, []want{
			{22, allowedAny, allowedAny}, {3306, blocked, blocked},
		}},
		{"docker", map[string]string{"iptables-save": "docker-v4.save", "ip6tables-save": "docker-v6.save"}, []want{
			{8080, allowedAny, "disabled any"}, {22, blocked, "disabled any"}, {6379, blocked, "disabled any"},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmds := map[string]string{}
			for cmd, file := range c.files {
				cmds[cmd] = savedFile(t, file)
			}
			r := rulesFrom(cmds)
			if c.name == "docker" {
				r = readLinuxRules(fakeRules(cmds), newRuleHost([]netInterface{testIface("eth0", "172.17.0.2/16"), testIface("docker0", "172.18.0.1/16")}))
			}
			for _, w := range c.want {
				if v4, v6 := r.text("tcp", w.port, "::"); v4 != w.v4 || v6 != w.v6 {
					t.Errorf("port %d: %q, %q; want %q, %q", w.port, v4, v6, w.v4, w.v6)
				}
			}
		})
	}
}

// nftList is a listing with one inet input chain and the given rule
// expressions, each a JSON array.
func nftList(policy string, rules ...string) string {
	var b strings.Builder
	b.WriteString(`{"nftables":[{"metainfo":{"json_schema_version":1}},{"table":{"family":"inet","name":"f"}},` +
		`{"chain":{"family":"inet","table":"f","name":"in","type":"filter","hook":"input","prio":0,"policy":"` + policy + `"}},` +
		`{"chain":{"family":"inet","table":"f","name":"sub"}},` +
		`{"set":{"family":"inet","table":"f","name":"admins","type":"ipv4_addr","elem":[{"prefix":{"addr":"10.0.0.0","len":8}},{"elem":{"val":"192.0.2.1","timeout":60}}]}},` +
		`{"set":{"family":"inet","table":"f","name":"empty","type":"ipv4_addr"}}`)
	for _, r := range rules {
		chain := "in"
		if rest, ok := strings.CutPrefix(r, "sub:"); ok {
			chain, r = "sub", rest
		}
		b.WriteString(`,{"rule":{"family":"inet","table":"f","chain":"` + chain + `","expr":` + r + `}}`)
	}
	return b.String() + "]}"
}

func TestNftVerdicts(t *testing.T) {
	field := func(proto, name, op, right string) string {
		return `{"match":{"op":"` + op + `","left":{"payload":{"protocol":"` + proto + `","field":"` + name + `"}},"right":` + right + `}}`
	}
	port := func(right string) string { return field("tcp", "dport", "==", right) }
	const accept, drop = `{"accept":null}`, `{"drop":null}`
	rule := func(parts ...string) string { return "[" + strings.Join(parts, ",") + "]" }
	meta := func(key, op, right string) string {
		return `{"match":{"op":"` + op + `","left":{"meta":{"key":"` + key + `"}},"right":` + right + `}}`
	}
	cases := []struct {
		name, policy string
		rules        []string
		v4, v6       string // tcp/22
	}{
		{"default deny", "drop", nil, blocked, blocked},
		{"no rules", "accept", nil, "disabled any", "disabled any"},
		{"a port", "drop", []string{rule(port("22"), accept)}, allowedAny, allowedAny},
		{"a set of ports", "drop", []string{rule(port(`{"set":[80,{"range":[20,25]}]}`), accept)}, allowedAny, allowedAny},
		{"ports above", "accept", []string{rule(field("tcp", "dport", ">", "21"), drop)}, blocked, blocked},
		{"not a port", "accept", []string{rule(field("tcp", "dport", "!=", "80"), drop)}, blocked, blocked},
		{"th dport", "drop", []string{rule(meta("l4proto", "==", `{"set":["tcp","udp"]}`), field("th", "dport", "==", "22"), accept)}, allowedAny, allowedAny},
		{"named set", "drop", []string{rule(field("ip", "saddr", "==", `"@admins"`), port("22"), accept)}, "allowed specific 10.0.0.0/8 192.0.2.1", blocked},
		{"not in a named set", "accept", []string{rule(field("ip", "saddr", "!=", `"@admins"`), drop)}, "allowed specific 10.0.0.0/8 192.0.2.1", allowedAny},
		{"empty set", "drop", []string{rule(field("ip", "saddr", "==", `"@empty"`), accept)}, blocked, blocked},
		{"a set that isn't listed", "drop", []string{rule(field("ip", "saddr", "==", `"@gone"`), accept)}, unsupported, unsupported},
		{"IPv6 source", "drop", []string{rule(field("ip6", "saddr", "==", `{"prefix":{"addr":"fd00::","len":8}}`), accept)}, blocked, "allowed specific fd00::/8"},
		{"verdict map on port", "drop", []string{rule(`{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":{"set":[[22,{"accept":null}],[80,{"drop":null}]]}}}`)}, allowedAny, allowedAny},
		{"verdict map on address", "accept", []string{rule(`{"vmap":{"key":{"payload":{"protocol":"ip","field":"saddr"}},"data":{"set":[["10.0.0.1",{"accept":null}],[{"prefix":{"addr":"0.0.0.0","len":0}},{"jump":{"target":"sub"}}]]}}}`), "sub:" + rule(drop)}, "allowed specific 10.0.0.1", allowedAny},
		{"rules after a verdict map", "drop", []string{rule(`{"vmap":{"key":{"ct":{"key":"state"}},"data":{"set":[["established",{"accept":null}],["invalid",{"drop":null}]]}}}`), rule(port("22"), accept)}, allowedAny, allowedAny},
		{"address and port together", "drop", []string{rule(`{"match":{"op":"==","left":{"concat":[{"payload":{"protocol":"ip","field":"saddr"}},{"payload":{"protocol":"tcp","field":"dport"}}]},"right":{"set":[{"concat":["10.0.0.5",22]},{"concat":["10.0.0.6",80]}]}}}`, accept)}, "allowed specific 10.0.0.5", blocked},
		{"only IPv4", "drop", []string{rule(meta("nfproto", "==", `"ipv4"`), accept)}, allowedAny, blocked},
		{"loopback", "drop", []string{rule(meta("iifname", "==", `"lo"`), accept)}, blocked, blocked},
		{"interface pattern", "drop", []string{rule(meta("iifname", "==", `"eth*"`), accept)}, allowedAny, allowedAny},
		{"sub chain returns", "drop", []string{rule(`{"jump":{"target":"sub"}}`), rule(port("22"), accept), "sub:" + rule(field("ip", "saddr", "==", `"10.9.9.9"`), drop), "sub:" + rule(`{"return":null}`)}, allowedAny, allowedAny},
		{"rate limit", "drop", []string{rule(port("22"), `{"limit":{"rate":5,"per":"minute"}}`, accept)}, unsupported, unsupported},
		{"rate limit on another port", "drop", []string{rule(port("80"), `{"limit":{"rate":5,"per":"minute"}}`, accept)}, blocked, blocked},
		{"mark", "drop", []string{rule(meta("mark", "==", "1"), accept)}, unsupported, unsupported},
		{"unknown statement", "drop", []string{rule(`{"queue":{"num":1}}`)}, unsupported, unsupported},
		{"opaque xt match", "drop", []string{rule(`{"xt":{"type":"match","name":"recent"}}`, accept)}, unsupported, unsupported},
		{"counter and log", "drop", []string{rule(port("22"), `{"counter":{"packets":1,"bytes":60}}`, `{"log":{"prefix":"x"}}`, accept)}, allowedAny, allowedAny},
		{"syn flags", "drop", []string{rule(`{"match":{"op":"==","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},{"|":["fin","syn","rst","ack"]}]},"right":"syn"}}`, port("22"), accept)}, allowedAny, allowedAny},
		{"reverse path filter", "accept", []string{rule(`{"match":{"op":"==","left":{"fib":{"result":"oif","flags":["saddr","iif"]}},"right":false}}`, drop)}, allowedAny, allowedAny},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := rulesFrom(map[string]string{"nft -j list ruleset": nftList(c.policy, c.rules...)})
			if v4, v6 := r.text("tcp", 22, "::"); v4 != c.v4 || v6 != c.v6 {
				t.Errorf("got %q, %q; want %q, %q", v4, v6, c.v4, c.v6)
			}
		})
	}
}

// The agent's own DLP table and other hooks don't count, an iptables-nft
// table is taken from iptables-save, and its opaque nft copy doesn't make a
// known verdict unknown.
func TestNftBesideIptables(t *testing.T) {
	const xt = `{"nftables":[{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","prio":0,"policy":"drop"}},` +
		`{"rule":{"family":"ip","table":"filter","chain":"INPUT","expr":[{"xt":{"type":"match","name":"comment"}},{"accept":null}]}},` +
		`{"chain":{"family":"inet","table":"sentinelgo_upload","name":"out","type":"nat","hook":"output","prio":-100,"policy":"accept"}},` +
		`{"rule":{"family":"inet","table":"sentinelgo_upload","chain":"out","expr":[{"redirect":{"port":8080}}]}},` +
		`{"chain":{"family":"inet","table":"extra","name":"in","type":"filter","hook":"input","prio":10,"policy":"accept"}},` +
		`{"rule":{"family":"inet","table":"extra","chain":"in","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},{"drop":null}]}}]}`
	save := "# Generated by iptables-save v1.8.10 (nf_tables) on Thu Jan  1 00:00:00 2027\n" +
		saved("DROP", "-A INPUT -p tcp -m multiport --dports 22,80 -m comment --comment x -j ACCEPT\n")
	r := rulesFrom(map[string]string{"iptables-save": save, "ip6tables-save": "", "nft -j list ruleset": xt})
	for port, want := range map[uint16][2]string{22: {allowedAny, allowedAny}, 80: {blocked, blocked}, 8080: {blocked, allowedAny}} {
		if v4, v6 := r.text("tcp", port, "::"); v4 != want[0] || v6 != want[1] {
			t.Errorf("port %d: %q, %q; want %q", port, v4, v6, want)
		}
	}
	// Without iptables-save the opaque rule can't be evaluated.
	r = rulesFrom(map[string]string{"nft -j list ruleset": xt})
	if v4, _ := r.text("tcp", 22, "0.0.0.0"); v4 != unsupported {
		t.Errorf("without iptables-save: %q", v4)
	}
}

// kube-proxy's NAT rules for other hosts don't make this host's ports
// unknown.
func TestNftMapTargets(t *testing.T) {
	list := func(target string) string {
		return `{"nftables":[{"chain":{"family":"ip","table":"kube","name":"pre","type":"nat","hook":"prerouting","prio":-100,"policy":"accept"}},` +
			`{"rule":{"family":"ip","table":"kube","chain":"pre","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":80}},{"dnat":` + target + `}]}},` +
			`{"chain":{"family":"ip","table":"kube","name":"in","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}`
	}
	for _, c := range []struct{ name, target, want string }{
		{"pods", `{"addr":{"map":{"key":{"numgen":{"mode":"random","mod":2}},"data":{"set":[[0,"10.1.0.5"],[1,{"concat":["10.1.0.6",8080]}]]}}}}`, blocked},
		{"this host among them", `{"addr":{"map":{"key":{"numgen":{"mode":"random","mod":2}},"data":{"set":[[0,"10.1.0.5"],[1,"192.168.1.10"]]}}},"port":22}`, blocked},
	} {
		r := rulesFrom(map[string]string{"nft -j list ruleset": list(c.target)})
		if v4, _ := r.text("tcp", 22, "0.0.0.0"); v4 != c.want {
			t.Errorf("%s: %q, want %q", c.name, v4, c.want)
		}
		if v4, _ := r.text("tcp", 80, "0.0.0.0"); v4 == blocked {
			t.Errorf("%s: the redirected port is %q", c.name, v4)
		}
	}
}

// fuzzVerdicts checks that a listing is evaluated without panicking and in
// bounded time, and that a family that can't be read is unknown.
func fuzzVerdicts(t *testing.T, cmds map[string]string) {
	r := rulesFrom(cmds)
	check := byFamily(nil, r.check(nil))
	for _, p := range r.withPublished([]shared.ListeningPort{{Protocol: "tcp", Port: 22, Address: "::"}, {Protocol: "udp", Port: 53, Address: "10.0.0.1"}}) {
		if res := check(p); res.verdict == "" {
			t.Errorf("no verdict for %+v", p)
		}
	}
}

func FuzzIptablesSave(f *testing.F) {
	for _, name := range []string{"ubuntu-v4.save", "debian-v6.save", "docker-v4.save"} {
		f.Add(savedFile(f, name))
	}
	f.Add(saved("DROP", "-A INPUT -j CUSTOM\n-A CUSTOM -g CUSTOM\n-A INPUT -p tcp ! --dport 1: -j DNAT --to-destination [::1]:1-2\n"))
	f.Fuzz(func(t *testing.T, out string) {
		fuzzVerdicts(t, map[string]string{"iptables-save": out, "ip6tables-save": out})
	})
}

func FuzzNftRuleset(f *testing.F) {
	f.Add(savedFile(f, "debian-nft.json"))
	f.Add(nftList("drop", `[{"vmap":{"key":{"concat":[{"meta":{"key":"iifname"}},{"payload":{"protocol":"th","field":"dport"}}]},"data":{"set":[[{"concat":["eth0",22]},{"goto":{"target":"sub"}}]]}}}]`))
	f.Fuzz(func(t *testing.T, out string) {
		fuzzVerdicts(t, map[string]string{"nft -j list ruleset": out})
	})
}
