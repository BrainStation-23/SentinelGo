package tray

import (
	"bufio"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// Each pixmap is the spec's ARGB32: four bytes a pixel, alpha first.
func TestSNIPixmaps(t *testing.T) {
	px := sniPixmaps(2)
	if len(px) != len(pixmapSizes) {
		t.Fatalf("%d pixmaps", len(px))
	}
	for i, p := range px {
		n := pixmapSizes[i]
		if int(p.W) != n || int(p.H) != n || len(p.Data) != n*n*4 {
			t.Errorf("pixmap %d: %dx%d, %d bytes", i, p.W, p.H, len(p.Data))
		}
	}
	// The top-right pixel of the badge is red: alpha, then R.
	p := px[len(px)-1]
	n := int(p.W)
	i := (2*n + n - 6) * 4
	if p.Data[i] != 0xff || p.Data[i+1] != badgeRed.R {
		t.Errorf("badge pixel = % x", p.Data[i:i+4])
	}
}

// startBus runs a private session bus for the test and points
// DBUS_SESSION_BUS_ADDRESS at it.
func startBus(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon isn't installed")
	}
	cmd := exec.Command(path, "--session", "--nofork", "--print-address") // #nosec G204 -- the system's dbus-daemon
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("dbus-daemon won't start: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatalf("no bus address: %v", err)
	}
	addr := strings.TrimSpace(line)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", addr)
	return addr
}

// fakeWatcher is the desktop's StatusNotifierWatcher.
type fakeWatcher struct{ reg chan string }

func (w *fakeWatcher) RegisterStatusNotifierItem(service string) *dbus.Error {
	w.reg <- service
	return nil
}

func startWatcher(t *testing.T) (*dbus.Conn, *fakeWatcher) {
	t.Helper()
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	w := &fakeWatcher{reg: make(chan string, 4)}
	if err := conn.Export(w, watcherPath, watcherName); err != nil {
		t.Fatal(err)
	}
	if reply, err := conn.RequestName(watcherName, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("watcher name: %v %v", reply, err)
	}
	return conn, w
}

func registered(t *testing.T, w *fakeWatcher) string {
	t.Helper()
	select {
	case name := <-w.reg:
		return name
	case <-time.After(5 * time.Second):
		t.Fatal("the item didn't register with the watcher")
	}
	return ""
}

func property(t *testing.T, obj dbus.BusObject, name string) any {
	t.Helper()
	v, err := obj.GetProperty(sniIface + "." + name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v.Value()
}

func eventuallyLinux(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// With no tray on the desktop the badge says so and exits.
func TestRunLinux_NoWatcher(t *testing.T) {
	startBus(t)
	err := run(make(chan State), func() {})
	if err == nil || !strings.Contains(err.Error(), "no tray") {
		t.Fatalf("run = %v, want no tray", err)
	}
}

func TestRunLinux_NoBus(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/sentinelgo-test-bus")
	if err := run(make(chan State), func() {}); err == nil || !strings.Contains(err.Error(), "session bus") {
		t.Fatalf("run = %v, want a session bus error", err)
	}
}

// The item registers with the watcher, shows each state through its
// properties, opens on a click, registers again with a new watcher, hides
// at 0 and ends with the pipe.
func TestRunLinux(t *testing.T) {
	startBus(t)
	watcherConn, w := startWatcher(t)

	var opens atomic.Int32
	states := make(chan State)
	done := make(chan error, 1)
	go func() { done <- run(states, func() { opens.Add(1) }) }()
	name := registered(t, w)
	if !strings.HasPrefix(name, "org.kde.StatusNotifierItem-") {
		t.Fatalf("registered %q", name)
	}

	client, err := dbus.ConnectSessionBus()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	obj := client.Object(name, sniPath)
	if got := property(t, obj, "Status"); got != "Passive" {
		t.Errorf("Status before any state = %v", got)
	}

	states <- State{Count: 2, Tooltip: "SentinelGo: 2 IT requests"}
	eventuallyLinux(t, "Active", func() bool { return property(t, obj, "Status") == "Active" })
	if got := property(t, obj, "Title"); got != "SentinelGo: 2 IT requests" {
		t.Errorf("Title = %v", got)
	}
	if v, err := obj.GetProperty(sniIface + ".IconPixmap"); err != nil || !strings.HasPrefix(v.Signature().String(), "a(iiay)") {
		t.Errorf("IconPixmap = %v, %v", v, err)
	}
	if v, err := obj.GetProperty(sniIface + ".ToolTip"); err != nil || v.Signature().String() != "(sa(iiay)ss)" {
		t.Errorf("ToolTip = %v, %v", v, err)
	}

	for _, m := range []string{"Activate", "SecondaryActivate", "ContextMenu"} {
		if err := obj.Call(sniIface+"."+m, 0, int32(1), int32(2)).Err; err != nil {
			t.Errorf("%s: %v", m, err)
		}
	}
	if err := obj.Call(sniIface+".Scroll", 0, int32(1), "vertical").Err; err != nil {
		t.Errorf("Scroll: %v", err)
	}
	if n := opens.Load(); n != 3 {
		t.Errorf("opens = %d, want 3 (scrolling doesn't open)", n)
	}

	var xml string
	if err := obj.Call("org.freedesktop.DBus.Introspectable.Introspect", 0).Store(&xml); err != nil || !strings.Contains(xml, sniIface) || !strings.Contains(xml, "Activate") {
		t.Errorf("Introspect = %v (%d bytes)", err, len(xml))
	}

	// The desktop shell restarts: a new watcher hears from the item again.
	_ = watcherConn.Close()
	_, w2 := startWatcher(t)
	if got := registered(t, w2); got != name {
		t.Errorf("registered again as %q, want %q", got, name)
	}

	states <- State{}
	eventuallyLinux(t, "Passive", func() bool { return property(t, obj, "Status") == "Passive" })

	close(states)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("run didn't return after the pipe closed")
	}
}
