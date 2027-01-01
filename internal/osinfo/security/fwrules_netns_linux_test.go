//go:build linux

package security

// The verdicts against the kernel (#747, #748, #749): rules are loaded in a
// network namespace, real connections are made over IPv4 and IPv6, and the
// outcome is compared with the verdict. Needs root, iproute2, iptables and
// nftables; CI runs it as root and fails if it was skipped.

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"sentinelgo/internal/osinfo/shared"
)

const (
	nsServer = "sgfw-srv"
	nsClient = "sgfw-cli"
	nsCtr    = "sgfw-ctr"
)

func command(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...) // #nosec G204 -- test commands
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		err = fmt.Errorf("%v: %s", args, ee.Stderr)
	}
	return string(out), err
}

func must(t *testing.T, args ...string) {
	t.Helper()
	if _, err := command(t, "", args...); err != nil {
		t.Fatal(err)
	}
}

// inNetns runs fn on a thread in a network namespace. Sockets fn opens stay
// in it.
func inNetns(t *testing.T, name string, fn func()) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()                  // the thread ends with the goroutine
		f, err := os.Open("/run/netns/" + name) // #nosec G304 -- test namespace
		if err == nil {
			err = unix.Setns(int(f.Fd()), unix.CLONE_NEWNET) // #nosec G115 -- a descriptor
			_ = f.Close()
		}
		if err == nil {
			fn()
		}
		done <- err
	}()
	if err := <-done; err != nil {
		t.Fatalf("netns %s: %v", name, err)
	}
}

// netnsLab is a client with two addresses per family, a server, and a
// container behind the server's docker0.
func netnsLab(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root: creates network namespaces")
	}
	for _, tool := range []string{"ip", "nft", "iptables-restore", "ip6tables-restore"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}
	clean := func() {
		for _, ns := range []string{nsServer, nsClient, nsCtr} {
			_, _ = command(t, "", "ip", "netns", "del", ns)
		}
	}
	clean()
	t.Cleanup(clean)
	if _, err := command(t, "", "ip", "netns", "add", nsServer); err != nil {
		t.Skipf("can't create network namespaces: %v", err)
	}
	for _, ns := range []string{nsServer, nsClient, nsCtr} {
		if ns != nsServer {
			must(t, "ip", "netns", "add", ns)
		}
		must(t, "ip", "-n", ns, "link", "set", "lo", "up")
	}
	link := func(ns1, if1, ns2, if2 string) {
		must(t, "ip", "link", "add", if1, "netns", ns1, "type", "veth", "peer", "name", if2, "netns", ns2)
		must(t, "ip", "-n", ns1, "link", "set", if1, "up")
		must(t, "ip", "-n", ns2, "link", "set", if2, "up")
	}
	link(nsServer, "eth0", nsClient, "eth0")
	link(nsServer, "docker0", nsCtr, "eth0")
	for _, a := range [][3]string{
		{nsServer, "eth0", "10.90.0.1/24"}, {nsServer, "eth0", "fd90::1/64"},
		{nsServer, "docker0", "172.17.0.1/16"}, {nsServer, "docker0", "fd17::1/64"},
		{nsClient, "eth0", "10.90.0.2/24"}, {nsClient, "eth0", "10.90.0.3/24"}, {nsClient, "eth0", "fd90::2/64"}, {nsClient, "eth0", "fd90::3/64"},
		{nsCtr, "eth0", "172.17.0.2/16"}, {nsCtr, "eth0", "fd17::2/64"},
	} {
		args := []string{"ip", "-n", a[0], "addr", "add", a[2], "dev", a[1]}
		if strings.Contains(a[2], "::") {
			args = append(args, "nodad")
		}
		must(t, args...)
	}
	must(t, "ip", "-n", nsCtr, "route", "add", "default", "via", "172.17.0.1")
	must(t, "ip", "-n", nsCtr, "-6", "route", "add", "default", "via", "fd17::1")
	for _, key := range []string{"net/ipv4/ip_forward", "net/ipv6/conf/all/forwarding"} {
		must(t, "ip", "netns", "exec", nsServer, "sh", "-c", "echo 1 > /proc/sys/"+key)
	}
}

func listenIn(t *testing.T, ns string, ports ...int) {
	t.Helper()
	inNetns(t, ns, func() {
		for _, p := range ports {
			l, err := net.Listen("tcp", fmt.Sprintf("[::]:%d", p))
			if err != nil {
				t.Errorf("listen: %v", err)
				return
			}
			t.Cleanup(func() { _ = l.Close() })
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					_ = c.Close()
				}
			}()
		}
	})
}

// connects reports whether a connection from a client address gets through.
func connects(t *testing.T, from string, port int) bool {
	t.Helper()
	to := "10.90.0.1"
	if strings.Contains(from, ":") {
		to = "fd90::1"
	}
	ok := false
	inNetns(t, nsClient, func() {
		d := net.Dialer{Timeout: 400 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("tcp", net.JoinHostPort(to, fmt.Sprint(port)))
		if err == nil {
			ok = true
			_ = c.Close()
		}
	})
	return ok
}

type dial struct {
	from string
	port int
	in   bool
}

// dialAll tries every port from every client address at the same time.
func dialAll(t *testing.T, clients []string, ports []int) []dial {
	t.Helper()
	dials := make([]dial, 0, len(ports)*len(clients))
	for _, port := range ports {
		for _, from := range clients {
			dials = append(dials, dial{from: from, port: port})
		}
	}
	var wg sync.WaitGroup
	for i := range dials {
		wg.Go(func() { dials[i].in = connects(t, dials[i].from, dials[i].port) })
	}
	wg.Wait()
	return dials
}

// netnsRules reads the server's rules the way the agent does.
func netnsRules(t *testing.T) *linuxRules {
	t.Helper()
	var ifaces []netInterface
	inNetns(t, nsServer, func() { ifaces, _ = listInterfaces() })
	return readLinuxRules(ruleSource{
		run: func(name string, args ...string) (string, bool) {
			out, err := command(t, "", append([]string{"ip", "netns", "exec", nsServer, name}, args...)...)
			if err != nil {
				t.Logf("%s: %v", name, err)
			}
			return out, err == nil
		},
		installed: func(name string) bool { _, err := exec.LookPath(name); return err == nil },
		nftLoaded: nftModuleLoaded,
		legacyTables: func(f int) bool {
			file := map[int]string{4: "ip_tables_names", 6: "ip6_tables_names"}[f]
			out, _ := command(t, "", "ip", "netns", "exec", nsServer, "cat", "/proc/net/"+file)
			return strings.TrimSpace(out) != ""
		},
	}, newRuleHost(ifaces))
}

// loadRules loads iptables-restore input for one family, or an nft script.
func loadRules(t *testing.T, tool, rules string) {
	t.Helper()
	args := []string{"ip", "netns", "exec", nsServer, tool}
	if tool == "nft" {
		args = append(args, "-f", "-")
	}
	if _, err := command(t, rules, args...); err != nil {
		t.Fatalf("%s: %v\n%s", tool, err, rules)
	}
}

// TestRuleVerdictsAgainstKernel checks every verdict: a port that accepts a
// connection is never "blocked", and a source that is let in is among the
// reported ones.
func TestRuleVerdictsAgainstKernel(t *testing.T) {
	netnsLab(t)
	ports := []int{22, 80, 3306, 5432, 6379, 8080}
	listenIn(t, nsServer, ports...)
	listenIn(t, nsCtr, 5432, 80)
	clients := []string{"10.90.0.2", "10.90.0.3", "fd90::2", "fd90::3"}

	filter := func(policy, rules string) string {
		return "*filter\n:INPUT " + policy + " [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n" +
			"-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n" + rules + "COMMIT\n"
	}
	// IPv6 needs neighbour discovery to work under a default deny.
	nd := "-A INPUT -p ipv6-icmp -j ACCEPT\n"
	nftND := "ct state established,related accept\nmeta l4proto ipv6-icmp accept\n"
	docker := func(dnat, user string) string {
		return "*nat\n:PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n" +
			"-A DOCKER ! -i docker0 -p tcp -m tcp --dport 5432 -j DNAT --to-destination " + dnat + "\nCOMMIT\n" +
			"*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:DOCKER - [0:0]\n:DOCKER-USER - [0:0]\n" + nd +
			"-A FORWARD -j DOCKER-USER\n-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A FORWARD -o docker0 -j DOCKER\n" +
			"-A DOCKER ! -i docker0 -o docker0 -p tcp -m tcp --dport 5432 -j ACCEPT\n" + user + "-A DOCKER-USER -j RETURN\nCOMMIT\n"
	}
	docker4 := func(user string) string { return strings.Replace(docker("172.17.0.2:5432", user), nd, "", 1) }

	type load struct{ tool, rules string }
	cases := []struct {
		name  string
		loads []load
		want  map[string]string // "port/family" → verdict
		// closed are the "port source" pairs that don't connect though the
		// port is open to (nearly) any address, or reached through another port.
		closed []string
	}{
		{"no rules", nil, map[string]string{"22/4": "disabled any", "22/6": "disabled any"}, nil},
		{"iptables default deny", []load{
			{"iptables-restore", filter("DROP", "-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -s 10.90.0.2/32 -p tcp -m multiport --dports 80,3306 -j ACCEPT\n")},
			{"ip6tables-restore", filter("DROP", nd+"-A INPUT -s fd90::3/128 -p tcp --dport 22 -j ACCEPT\n")},
		}, map[string]string{"22/4": allowedAny, "80/4": "allowed specific 10.90.0.2", "8080/4": blocked, "22/6": "allowed specific fd90::3", "80/6": blocked}, nil},
		{"iptables blocklist, IPv6 open", []load{
			{"iptables-restore", filter("ACCEPT", "-A INPUT -p tcp --dport 3306 -j REJECT --reject-with tcp-reset\n-A INPUT ! -s 10.90.0.3/32 -p tcp --dport 6379 -j DROP\n")},
		}, map[string]string{"3306/4": blocked, "6379/4": "allowed specific 10.90.0.3", "22/4": allowedAny, "3306/6": "disabled any"}, nil},
		{"iptables unsupported match", []load{
			{"iptables-restore", filter("DROP", "-A INPUT -p tcp --dport 22 -m limit --limit 100/sec -j ACCEPT\n-A INPUT -p tcp --dport 80 -j ACCEPT\n")},
		}, map[string]string{"22/4": unsupported, "80/4": allowedAny, "3306/4": blocked}, nil},
		{"nft inet table", []load{{"nft", "table inet f {\nset admins { type ipv4_addr; flags interval; elements = { 10.90.0.2/31 } }\n" +
			"map ports { type inet_service : verdict; elements = { 80 : accept, 3306 : drop } }\n" +
			"chain in { type filter hook input priority 0; policy drop;\n" + nftND + "ip saddr @admins tcp dport { 22, 6000-7000 } accept\nip6 saddr fd90::2 tcp dport 22 accept\ntcp dport vmap @ports\n}\n}\n"}},
			map[string]string{"22/4": "allowed specific 10.90.0.2/31", "6379/4": "allowed specific 10.90.0.2/31", "80/4": allowedAny, "3306/4": blocked, "22/6": "allowed specific fd90::2", "80/6": allowedAny, "8080/6": blocked}, nil},
		{"nft two input chains", []load{{"nft", "table inet a { chain first { type filter hook input priority -10; policy accept;\ntcp dport 80 drop\nip saddr 10.90.0.2 tcp dport 22 drop\n}\n}\n" +
			"table ip b { chain in { type filter hook input priority 10; policy drop;\nct state established,related accept\ntcp dport { 22, 80 } accept\n}\n}\n" +
			"table ip6 c { chain in { type filter hook input priority 10; policy drop;\n" + nftND + "tcp dport 3306 accept\n}\n}\n"}},
			map[string]string{"80/4": blocked, "22/4": allowedAny, "3306/4": blocked, "3306/6": allowedAny, "22/6": blocked}, []string{"22 10.90.0.2"}},
		{"nft beside iptables", []load{
			{"iptables-restore", filter("DROP", "-A INPUT -p tcp -m tcp --dport 22 -m comment --comment ssh -j ACCEPT\n-A INPUT -p tcp -m multiport --dports 80,8080 -j ACCEPT\n")},
			{"nft", "table inet extra { chain in { type filter hook input priority 5; policy accept;\nip saddr != 10.90.0.3 tcp dport 22 drop\ntcp dport 8080 reject\n}\n}\n"},
		}, map[string]string{"22/4": "allowed specific 10.90.0.3", "80/4": allowedAny, "8080/4": blocked, "22/6": allowedAny, "8080/6": blocked}, nil},
		{"nft prerouting drop", []load{{"nft", "table inet pre { chain p { type filter hook prerouting priority -300; policy accept;\ntcp dport 3306 drop\n}\n}\n"}},
			map[string]string{"3306/4": blocked, "3306/6": blocked, "22/4": "allowed any"}, nil},
		{"nft unsupported expression", []load{{"nft", "table inet f { chain in { type filter hook input priority 0; policy drop;\n" + nftND + "tcp dport 22 limit rate 100/second accept\ntcp dport 80 accept\n}\n}\n"}},
			map[string]string{"22/4": unsupported, "80/4": allowedAny, "3306/6": blocked}, nil},
		{"redirected port", []load{{"nft", "table ip n { chain p { type nat hook prerouting priority -100;\ntcp dport 80 redirect to :8080\n}\n}\n" +
			"table inet f { chain in { type filter hook input priority 0; policy drop;\n" + nftND + "ct status dnat accept\n}\n}\n"}},
			map[string]string{"8080/4": allowedAny, "80/4": allowedAny, "22/4": blocked, "8080/6": blocked}, []string{"8080 10.90.0.2", "8080 10.90.0.3"}},
		// Prerouting chains after the NAT one see the new port.
		{"nft prerouting filter after NAT", []load{{"nft", "table inet n { chain p { type nat hook prerouting priority -100;\ntcp dport 80 redirect to :8080\ntcp dport 3306 redirect to :22\n}\n}\n" +
			"table inet f { chain p { type filter hook prerouting priority 10; policy accept;\ntcp dport { 22, 80 } drop\n}\n}\n"}},
			map[string]string{"80/4": allowedAny, "80/6": allowedAny, "3306/4": blocked, "3306/6": blocked, "22/4": blocked, "6379/4": allowedAny}, nil},
		{"published, dropped in prerouting after NAT", []load{{"iptables-restore", docker4("")}, {"ip6tables-restore", filter("DROP", nd)},
			{"nft", "table ip f { chain p { type filter hook prerouting priority 10; policy accept;\nip daddr 172.17.0.2 ip saddr != 10.90.0.3 ct state new drop\n}\n}\n"}},
			map[string]string{"5432/4": "allowed specific 10.90.0.3", "22/4": blocked}, nil},
		{"published, past a default deny", []load{{"iptables-restore", docker4("")}, {"ip6tables-restore", filter("DROP", nd)}},
			map[string]string{"5432/4": allowedAny, "5432/6": blocked, "22/4": blocked}, nil},
		{"published, limited in DOCKER-USER", []load{{"iptables-restore", docker4("-A DOCKER-USER -i eth0 ! -s 10.90.0.3/32 -j DROP\n")}, {"ip6tables-restore", filter("DROP", nd)}},
			map[string]string{"5432/4": "allowed specific 10.90.0.3", "5432/6": blocked}, nil},
		{"published on IPv6 too", []load{{"iptables-restore", docker4("")}, {"ip6tables-restore", docker("[fd17::2]:5432", "-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A DOCKER-USER -i eth0 ! -s fd90::2/128 -j DROP\n")}},
			map[string]string{"5432/4": allowedAny, "5432/6": "allowed specific fd90::2"}, nil},
		// Docker without IPv6 NAT: its proxy's own socket takes the connection.
		{"published through the proxy on IPv6", []load{{"iptables-restore", docker4("")}, {"ip6tables-restore", filter("DROP", nd+"-A INPUT -p tcp --dport 5432 -j ACCEPT\n")}},
			map[string]string{"5432/4": allowedAny, "5432/6": allowedAny, "22/6": blocked}, nil},
		{"published with nft", []load{{"nft", "table ip docker-bridges {\nchain nat-prerouting { type nat hook prerouting priority -100; policy accept;\nfib daddr type local counter jump nat-pre\n}\n" +
			"chain nat-pre {\niifname != \"docker0\" tcp dport 8080 counter dnat to 172.17.0.2:80\n}\n" +
			"chain filter-fwd { type filter hook forward priority 0; policy accept;\noifname vmap { \"docker0\" : jump filter-in }\n}\n" +
			"chain filter-in {\nct state established,related accept\niifname != \"docker0\" ip daddr 172.17.0.2 tcp dport 80 accept\ndrop\n}\n}\n" +
			"table inet f { chain in { type filter hook input priority 0; policy drop;\n" + nftND + "}\n}\n"}},
			map[string]string{"8080/4": allowedAny, "8080/6": blocked, "80/4": blocked}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			must(t, "ip", "netns", "exec", nsServer, "nft", "flush", "ruleset")
			for _, l := range c.loads {
				loadRules(t, l.tool, l.rules)
			}
			r := netnsRules(t)
			check := byFamily(nil, r.check(nil))
			dials := dialAll(t, clients, ports)
			for _, d := range dials {
				src := netip.MustParseAddr(d.from)
				got := check(shared.ListeningPort{Protocol: "tcp", Port: uint16(d.port), Address: "::"}).family(addrFamily(src)) // #nosec G115 -- small constants
				scope, addrs := reportedScope(*got)
				listed := got.verdict == firewallDisabled || scope == remoteAny || slices.ContainsFunc(addrs, func(a string) bool {
					rng, ok := parseAddrRange(a)
					return ok && newAddrSet(rng).contains(src)
				})
				switch {
				case d.in && got.verdict == firewallBlocked:
					t.Errorf("port %d from %s connects, but is reported blocked", d.port, d.from)
				case d.in && got.verdict != firewallUnknown && !listed:
					t.Errorf("port %d from %s connects, but isn't in the reported scope: %s", d.port, d.from, verdictText(got))
				case !d.in && listed && !slices.Contains(c.closed, fmt.Sprintf("%d %s", d.port, d.from)):
					t.Errorf("port %d from %s doesn't connect, but is reported %s", d.port, d.from, verdictText(got))
				}
			}
			for key, want := range c.want {
				var port uint16
				var family int
				if _, err := fmt.Sscanf(key, "%d/%d", &port, &family); err != nil {
					t.Fatal(err)
				}
				res := check(shared.ListeningPort{Protocol: "tcp", Port: port, Address: "::"})
				if got := verdictText(res.family(family)); got != want {
					t.Errorf("%s: %q, want %q", key, got, want)
				}
			}
		})
	}
}

// TestRandomRulesAgainstKernel loads random rule sets and checks what must
// hold for every one: a port that accepts a connection is never "blocked",
// and its source is among the reported ones. SENTINELGO_FW_SEED and
// SENTINELGO_FW_ROUNDS change the rule sets and how many there are.
func TestRandomRulesAgainstKernel(t *testing.T) {
	netnsLab(t)
	ports := []int{22, 80, 3306, 5432, 8080}
	listenIn(t, nsServer, ports...)
	listenIn(t, nsCtr, 80, 5432)
	clients := []string{"10.90.0.2", "10.90.0.3", "fd90::2", "fd90::3"}
	env := func(name string, def int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return n
		}
		return def
	}
	seed := env("SENTINELGO_FW_SEED", 1)
	known := 0
	for round := range env("SENTINELGO_FW_ROUNDS", 25) {
		rnd := randomRules{rand.New(rand.NewPCG(uint64(seed), uint64(round)))} // #nosec G404 G115 -- test data
		must(t, "ip", "netns", "exec", nsServer, "nft", "flush", "ruleset")
		v4, v6, nft := rnd.iptables(4), rnd.iptables(6), ""
		loadRules(t, "iptables-restore", v4)
		loadRules(t, "ip6tables-restore", v6)
		if rnd.IntN(2) == 0 {
			nft = rnd.nft()
			loadRules(t, "nft", nft)
		}
		check := byFamily(nil, netnsRules(t).check(nil))
		for _, d := range dialAll(t, clients, ports) {
			src := netip.MustParseAddr(d.from)
			got := check(shared.ListeningPort{Protocol: "tcp", Port: uint16(d.port), Address: "::"}).family(addrFamily(src)) // #nosec G115 -- small constants
			scope, addrs := reportedScope(*got)
			listed := scope == remoteAny || slices.ContainsFunc(addrs, func(a string) bool {
				rng, ok := parseAddrRange(a)
				return ok && newAddrSet(rng).contains(src)
			})
			if got.verdict != firewallUnknown {
				known++
			}
			if d.in && got.verdict != firewallUnknown && !listed {
				t.Errorf("round %d: port %d from %s connects, but is reported %s\n%s\n%s\n%s", round, d.port, d.from, verdictText(got), v4, v6, nft)
			}
			// The other way round only specific scopes must be exact.
			if !d.in && got.verdict == firewallAllowed && scope == remoteSpecific && listed && len(addrs) < maxRemoteAddresses {
				t.Errorf("round %d: port %d from %s doesn't connect, but is reported %s\n%s\n%s\n%s", round, d.port, d.from, verdictText(got), v4, v6, nft)
			}
		}
	}
	t.Logf("%d verdicts other than unknown", known)
	if known == 0 {
		t.Error("every verdict was unknown, so nothing was compared")
	}
}

type randomRules struct{ *rand.Rand }

func (r randomRules) pick(from ...string) string { return from[r.IntN(len(from))] }

func (r randomRules) source(family int) string {
	if family == 6 {
		return r.pick("fd90::2", "fd90::3", "fd90::2/127", "fd90::/64", "2001:db8::/32")
	}
	return r.pick("10.90.0.2", "10.90.0.3", "10.90.0.2/31", "10.90.0.0/24", "192.0.2.0/24")
}

func (r randomRules) iptablesRule(chain, in string, family int, targets ...string) string {
	rule := "-A " + chain
	if r.IntN(3) == 0 {
		rule += r.pick(" -s ", " -s ", " ! -s ") + r.source(family)
	}
	if r.IntN(5) == 0 {
		rule += r.pick(" -i ", " ! -i ") + r.pick(in, "lo", "docker0", "e+")
	}
	switch r.IntN(4) {
	case 0:
		rule += " -p tcp -m tcp" + r.pick(" ", " ", " ! ") + "--dport " + r.pick("22", "80", "3306:5432", "8080")
	case 1:
		rule += " -p tcp -m multiport --dports " + r.pick("22,80", "80:3306,8080", "5432")
	case 2:
		rule += " -p " + r.pick("tcp", "udp")
	}
	switch r.IntN(9) {
	case 0:
		rule += " -m conntrack --ctstate " + r.pick("NEW", "INVALID", "NEW,ESTABLISHED", "DNAT")
	case 1:
		rule += " -m mark --mark 0x1"
	}
	return rule + " -j " + r.pick(targets...) + "\n"
}

func (r randomRules) iptables(family int) string {
	to, icmp := "172.17.0.2", ""
	if family == 6 {
		to, icmp = "[fd17::2]", "-A INPUT -p ipv6-icmp -j ACCEPT\n-A FORWARD -p ipv6-icmp -j ACCEPT\n"
	}
	var b strings.Builder
	b.WriteString("*nat\n:PREROUTING ACCEPT [0:0]\n")
	if r.IntN(3) == 0 {
		b.WriteString("-A PREROUTING -p tcp -m tcp --dport " + r.pick("5432", "8080") + " -j DNAT --to-destination " + to + ":" + r.pick("80", "5432") + "\n")
	}
	if r.IntN(4) == 0 {
		b.WriteString("-A PREROUTING -p tcp -m tcp --dport 80 -j REDIRECT --to-ports " + r.pick("22", "8080") + "\n")
	}
	const established = " -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
	b.WriteString("COMMIT\n*filter\n:INPUT " + r.pick("ACCEPT", "DROP") + " [0:0]\n:FORWARD " + r.pick("ACCEPT", "DROP") + " [0:0]\n:C1 - [0:0]\n:C2 - [0:0]\n" +
		"-A INPUT" + established + "-A FORWARD" + established + icmp)
	for range r.IntN(6) {
		b.WriteString(r.iptablesRule("INPUT", "eth0", family, "ACCEPT", "DROP", "C1", "C1", "C2"))
	}
	for range r.IntN(4) {
		b.WriteString(r.iptablesRule("FORWARD", "eth0", family, "ACCEPT", "DROP", "C1", "C2"))
	}
	for range r.IntN(4) {
		b.WriteString(r.iptablesRule("C1", "eth0", family, "ACCEPT", "DROP", "RETURN", "C2"))
	}
	for range r.IntN(3) {
		b.WriteString(r.iptablesRule("C2", "eth0", family, "ACCEPT", "DROP", "RETURN"))
	}
	return b.String() + "COMMIT\n"
}

// nft is a second firewall beside the iptables one.
func (r randomRules) nft() string {
	var b strings.Builder
	b.WriteString("table inet extra {\nset s4 { type ipv4_addr; flags interval; elements = { " + r.pick("10.90.0.2", "10.90.0.0/24", "192.0.2.1") + " } }\n" +
		"chain sub {\n" + r.nftRule() + r.nftRule() + "}\nchain in {\ntype filter hook " + r.pick("input", "input", "prerouting", "forward") +
		" priority " + r.pick("-10", "10") + "; policy " + r.pick("accept", "accept", "drop") + ";\nct state established,related accept\nmeta l4proto ipv6-icmp accept\nmeta l4proto icmp accept\n")
	for range 1 + r.IntN(4) {
		b.WriteString(r.nftRule())
	}
	if r.IntN(2) == 0 {
		b.WriteString("jump sub\n")
	}
	if r.IntN(3) == 0 {
		b.WriteString("tcp dport vmap { 22 : " + r.pick("accept", "drop") + ", 80-5000 : " + r.pick("accept", "drop", "jump sub") + " }\n")
	}
	return b.String() + "}\n}\n"
}

func (r randomRules) nftRule() string {
	rule := r.pick("", "", "ip saddr @s4 ", "ip saddr != @s4 ", "ip saddr "+r.source(4)+" ", "ip6 saddr "+r.source(6)+" ", "ip6 saddr != "+r.source(6)+" ",
		"meta nfproto ipv4 ", "iifname \"eth0\" ", "iifname != \"docker0\" ", "meta mark 1 ")
	rule += r.pick("", "tcp dport 22 ", "tcp dport { 80, 3306 } ", "tcp dport != 8080 ", "tcp dport >= 3306 ", "tcp flags syn ", "meta l4proto udp ", "ct state new ")
	return rule + r.pick("accept", "drop", "counter drop", "return", "counter") + "\n"
}
