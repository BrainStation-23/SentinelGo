package security

import "testing"

func TestParseIptablesInput(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want inboundRules
		ok   bool
	}{
		{"not a listing", "iptables: Permission denied\n", inboundRules{}, false},
		{"drop policy", "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n", inboundRules{true, true}, true},
		{"open", "-P INPUT ACCEPT\n", inboundRules{}, true},
		{"final reject with comment", "-P INPUT ACCEPT\n-A INPUT -m comment --comment \"deny all the rest\" -j REJECT --reject-with icmp-port-unreachable\n", inboundRules{true, true}, true},
		{"drop all but loopback", "-P INPUT ACCEPT\n-A INPUT ! -i lo -j DROP\n", inboundRules{true, true}, true},
		{"accept all before the drop", "-P INPUT DROP\n-A INPUT -j ACCEPT\n-A INPUT -j DROP\n", inboundRules{false, true}, true},
		{"catch-all in a jumped chain", "-P INPUT ACCEPT\n-N IN\n-A INPUT -j IN\n-A IN -p tcp -m tcp --dport 22 -j ACCEPT\n-A IN -j DROP\n", inboundRules{true, true}, true},
		{"conditional jump", "-P INPUT ACCEPT\n-A INPUT -p tcp -j IN\n-A IN -j DROP\n", inboundRules{false, true}, true},
		{"returns before the drop", "-P INPUT ACCEPT\n-A INPUT -j IN\n-A IN -j RETURN\n-A IN -j DROP\n", inboundRules{}, true},
		{"log then drop", "-P INPUT ACCEPT\n-A INPUT -j LOG --log-prefix \"-j DROP \"\n-A INPUT -j DROP\n", inboundRules{true, true}, true},
		{"invalid packets only", "-P INPUT ACCEPT\n-A INPUT -m conntrack --ctstate INVALID -j DROP\n", inboundRules{false, true}, true},
		{"Docker chain in INPUT", "-P INPUT ACCEPT\n-A INPUT -j DOCKER-INPUT\n-A DOCKER-INPUT -j DROP\n", inboundRules{}, true},
		{"forward drop only", "-P INPUT ACCEPT\n-P FORWARD DROP\n-A FORWARD -j DROP\n", inboundRules{}, true},
		{"jump loop", "-P INPUT ACCEPT\n-A INPUT -j A\n-A A -j A\n", inboundRules{}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, ok := parseIptablesInput(c.out); got != c.want || ok != c.ok {
				t.Errorf("got %+v, %v; want %+v, %v", got, ok, c.want, c.ok)
			}
		})
	}
}

func TestParseNftInput(t *testing.T) {
	chain := func(family, policy, rules string) string {
		return "table " + family + " filter {\n\tset allowed {\n\t\ttype ipv4_addr\n\t\telements = { 10.0.0.1,\n\t\t\t     10.0.0.2 }\n\t}\n\n" +
			"\tchain input {\n\t\ttype filter hook input priority filter; policy " + policy + ";\n" + rules + "\t}\n\n" +
			"\tchain deny {\n\t\tcounter packets 4 bytes 240 drop\n\t}\n}\n"
	}
	cases := []struct {
		name string
		out  string
		want inboundRules
	}{
		{"empty rule set", "", inboundRules{}},
		{"drop policy", chain("inet", "drop", "\t\tiifname \"lo\" accept\n"), inboundRules{true, true}},
		{"open", chain("ip", "accept", "\t\ttcp dport { 22, 80 } accept\n"), inboundRules{}},
		{"final reject", chain("inet", "accept", "\t\tct state established,related accept\n\t\treject with icmpx admin-prohibited\n"), inboundRules{true, true}},
		{"final log and drop", chain("inet", "accept", "\t\tcounter packets 1 bytes 2 log prefix \"accept \" level info drop comment \"rest\"\n"), inboundRules{true, true}},
		{"all but loopback", chain("ip", "accept", "\t\tiifname != \"lo\" counter packets 1 bytes 2 drop\n"), inboundRules{true, true}},
		{"all but another interface", chain("ip", "accept", "\t\tiifname != \"eth0\" drop\n"), inboundRules{false, true}},
		{"jump to a deny chain", chain("ip", "accept", "\t\tjump deny\n"), inboundRules{true, true}},
		{"one port", chain("ip", "accept", "\t\ttcp dport 3306 drop\n"), inboundRules{false, true}},
		{"IPv6 only", chain("ip6", "drop", ""), inboundRules{}},
		{"Docker's tables", "table ip nat {\n\tchain DOCKER {\n\t\tiifname \"docker0\" return\n\t}\n}\ntable ip filter {\n\tchain DOCKER {\n\t\tiifname != \"docker0\" oifname \"docker0\" drop\n\t}\n\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tjump DOCKER\n\t}\n}\n", inboundRules{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := parseNftInput(c.out); got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}
