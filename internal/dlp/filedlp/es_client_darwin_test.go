package filedlp

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// These tests cover es_darwin.go without the Endpoint Security entitlement:
// the library is really loaded, messages are laid out in memory at the
// offsets TestESLayout checks against the SDK, and the calls that need a
// client are recorded by fakeESLib.

// setVar replaces a package variable for the test.
func setVar[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func loadES(t *testing.T) {
	t.Helper()
	if r := esLoad(); r != "" {
		t.Fatalf("libEndpointSecurity didn't load: %s", r)
	}
}

// esAnswer is one es_respond_auth_result call.
type esAnswer struct {
	msg    unsafe.Pointer
	result uint32
	cache  bool
}

// fakeESLib records the calls made to libEndpointSecurity. A call named in
// fail returns an error.
type fakeESLib struct {
	fail      map[string]bool
	newResult int32
	calls     []string
	muted     map[string]uint32
	events    []uint32
	answers   []esAnswer
	retained  int
	released  int
}

func (f *fakeESLib) call(name string) int32 {
	f.calls = append(f.calls, name)
	if f.fail[name] {
		return 1
	}
	return 0
}

const fakeESHandle = 42

func newFakeESLib(t *testing.T) *fakeESLib {
	t.Helper()
	loadES(t)
	f := &fakeESLib{fail: map[string]bool{}, muted: map[string]uint32{}}
	setVar(t, &esNewClientFn, func(client *uintptr, _ uintptr) int32 {
		f.call("new")
		if f.newResult == esNewClientSuccess {
			*client = fakeESHandle
		}
		return f.newResult
	})
	setVar(t, &esUnmuteAllTargetsFn, func(uintptr) int32 { return f.call("unmute_all") })
	setVar(t, &esInvertMutingFn, func(uintptr, uint32) int32 { return f.call("invert") })
	setVar(t, &esMutePathFn, func(_ uintptr, path string, typ uint32) int32 {
		r := f.call("mute")
		if r == 0 {
			f.muted[path] = typ
		}
		return r
	})
	setVar(t, &esUnmutePathFn, func(_ uintptr, path string, _ uint32) int32 {
		r := f.call("unmute")
		if r == 0 {
			delete(f.muted, path)
		}
		return r
	})
	setVar(t, &esSubscribeFn, func(_ uintptr, events *uint32, n uint32) int32 {
		f.events = slices.Clone(unsafe.Slice(events, n))
		return f.call("subscribe")
	})
	setVar(t, &esUnsubscribeAllFn, func(uintptr) int32 { return f.call("unsubscribe") })
	setVar(t, &esDeleteClientFn, func(uintptr) int32 { return f.call("delete") })
	setVar(t, &esRetainMessageFn, func(unsafe.Pointer) { f.retained++ })
	setVar(t, &esReleaseMessageFn, func(unsafe.Pointer) { f.released++ })
	setVar(t, &esRespondAuthFn, func(_ uintptr, msg unsafe.Pointer, result uint32, cache bool) int32 {
		f.answers = append(f.answers, esAnswer{msg, result, cache})
		return f.call("respond")
	})
	return f
}

// esMem lays out ES structs. It keeps every block it hands out reachable:
// the pointers between them are stored in memory the collector doesn't scan.
type esMem struct{ blocks [][]uint64 }

func newESMem(t *testing.T) *esMem {
	m := &esMem{}
	t.Cleanup(func() { runtime.KeepAlive(m) })
	return m
}

func (m *esMem) alloc(size int) unsafe.Pointer {
	b := make([]uint64, size/8+1)
	m.blocks = append(m.blocks, b)
	return unsafe.Pointer(&b[0])
}

func poke[T any](p unsafe.Pointer, off int, v T) { *(*T)(unsafe.Add(p, off)) = v }

func (m *esMem) token(p unsafe.Pointer, off int, s string) {
	if s == "" {
		return
	}
	data := m.alloc(len(s))
	copy(unsafe.Slice((*byte)(data), len(s)), s)
	poke(p, off+esTokLength, uint64(len(s)))
	poke(p, off+esTokData, data)
}

func (m *esMem) file(path string, dev int32, ino uint64) unsafe.Pointer {
	f := m.alloc(esFileStat + 144)
	m.token(f, esFilePath, path)
	poke(f, esFileStat, dev)
	poke(f, esFileStat+8, ino)
	return f
}

// message is an AUTH message from pid 321, uid 501, running /bin/cp, due in
// about a minute. The caller fills in the event.
func (m *esMem) message(event uint32) (msg, ev unsafe.Pointer) {
	proc := m.alloc(256)
	poke(proc, esProcRUID, uint32(501))
	poke(proc, esProcPID, int32(321))
	poke(proc, esProcIsPlatform, true)
	poke(proc, esProcExecutable, m.file("/bin/cp", 1, 2))
	msg = m.alloc(256)
	poke(msg, esMsgDeadline, machAbsoluteTimeFn()+uint64(time.Minute)/machNumer*machDenom)
	poke(msg, esMsgProcess, proc)
	poke(msg, esMsgActionType, uint32(esActionAuth))
	poke(msg, esMsgEventType, event)
	return msg, unsafe.Add(msg, esMsgEvent)
}

func TestParseESMessage(t *testing.T) {
	loadES(t)
	m := newESMem(t)
	truncated := m.file("/Volumes/USB/cut", 9, 9)
	poke(truncated, esFileTruncated, true)

	createNew := func(dir unsafe.Pointer, name string) unsafe.Pointer {
		msg, ev := m.message(esEventAuthCreate)
		poke(ev, esCreateDestType, uint32(esDestNewPath))
		poke(ev, esCreateFile, dir)
		m.token(ev, esCreateFilename, name)
		return msg
	}
	createOver := func(f unsafe.Pointer) unsafe.Pointer {
		msg, ev := m.message(esEventAuthCreate)
		poke(ev, esCreateDestType, uint32(esDestExistingFile))
		poke(ev, esCreateFile, f)
		return msg
	}
	copyTo := func(target, dir unsafe.Pointer, name string) unsafe.Pointer {
		msg, ev := m.message(esEventAuthCopyfile)
		poke(ev, esCopySource, m.file("/Users/a/src.txt", 7, 77))
		poke(ev, esCopyTargetFile, target)
		poke(ev, esCopyTargetDir, dir)
		m.token(ev, esCopyTargetName, name)
		return msg
	}
	usb := m.file("/Volumes/USB", 9, 1)
	old := m.file("/Volumes/USB/old.txt", 9, 3)
	unknown, _ := m.message(9999)

	for name, tc := range map[string]struct {
		msg  unsafe.Pointer
		want esEvent
	}{
		"create":                {createNew(usb, "new.txt"), esEvent{Kind: esCreate, Target: "/Volumes/USB/new.txt"}},
		"create at a root":      {createNew(m.file("/", 9, 1), "new.txt"), esEvent{Kind: esCreate, Target: "/new.txt"}},
		"create, bad name":      {createNew(usb, "../x"), esEvent{Kind: esCreate}},
		"create, dot name":      {createNew(usb, ".."), esEvent{Kind: esCreate}},
		"create, no name":       {createNew(usb, ""), esEvent{Kind: esCreate}},
		"create, truncated dir": {createNew(truncated, "new.txt"), esEvent{Kind: esCreate}},
		"create over":           {createOver(old), esEvent{Kind: esCreate, Target: "/Volumes/USB/old.txt", Existing: true}},
		"copy": {copyTo(nil, usb, "dst.txt"), esEvent{Kind: esCopyfile, Target: "/Volumes/USB/dst.txt",
			Source: "/Users/a/src.txt", SourceDev: 7, SourceIno: 77}},
		"copy over": {copyTo(old, usb, "old.txt"), esEvent{Kind: esCopyfile, Target: "/Volumes/USB/old.txt", Existing: true,
			Source: "/Users/a/src.txt", SourceDev: 7, SourceIno: 77}},
		"another event": {unknown, esEvent{}},
	} {
		t.Run(name, func(t *testing.T) {
			got := parseESMessage(tc.msg)
			if got.Remaining < 50*time.Second || got.Remaining > 61*time.Second {
				t.Errorf("remaining %v, want about a minute", got.Remaining)
			}
			tc.want.PID, tc.want.UID, tc.want.Exe, tc.want.Platform = 321, 501, "/bin/cp", true
			tc.want.Remaining = got.Remaining
			if got != tc.want {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
	if d := esRemaining(1); d != 0 {
		t.Errorf("a passed deadline leaves %v", d)
	}
}

// Without the entitlement macOS refuses the client; the reason must be one
// the status contract names. This is the real es_new_client.
func TestStartDarwinES_Refused(t *testing.T) {
	loadES(t)
	c, reason := startDarwinES("", func(int, esEvent) {})
	if c != nil {
		c.close()
		t.Skip("this test binary may create Endpoint Security clients")
	}
	if !slices.Contains([]string{esReasonNotEntitled, esReasonNoFDA, esReasonNotRoot}, reason) {
		t.Errorf("reason %q", reason)
	}
}

func TestStartDarwinES_Failures(t *testing.T) {
	f := newFakeESLib(t)
	f.newResult = esNewClientTooMany
	if c, reason := startDarwinES("", nil); c != nil || reason != esReasonTooMany {
		t.Errorf("too many clients: %v %q", c, reason)
	}
	f.newResult = esNewClientSuccess
	for _, name := range []string{"unmute_all", "invert"} {
		f.fail, f.calls = map[string]bool{name: true}, nil
		if c, reason := startDarwinES("", nil); c != nil || reason != esReasonError {
			t.Errorf("%s failed: %v %q", name, c, reason)
		}
		if !slices.Contains(f.calls, "delete") {
			t.Errorf("%s failed: the client was left behind (%v)", name, f.calls)
		}
	}
}

func TestDarwinES_Client(t *testing.T) {
	f := newFakeESLib(t)
	const self = "/Applications/SentinelGo.app/Contents/MacOS/sentinelgo"
	var ids []int
	var evs []esEvent
	c, reason := startDarwinES(self, func(id int, ev esEvent) {
		ids, evs = append(ids, id), append(evs, ev)
		if ev.Target == "/Volumes/USB/panic" {
			panic("handler")
		}
	})
	if c == nil {
		t.Fatalf("no client: %s", reason)
	}
	if typ, ok := f.muted[self]; !ok || typ != esMutePathLiteral {
		t.Errorf("our own executable isn't muted: %v", f.muted)
	}

	// Targets: only the difference is applied, and a failure is retried.
	if err := c.setTargets([]string{"/Volumes/A/", "/Volumes/B/"}); err != nil {
		t.Fatal(err)
	}
	if err := c.setTargets([]string{"/Volumes/B/", "/Volumes/C/"}); err != nil {
		t.Fatal(err)
	}
	checkTargets := func(want ...string) {
		t.Helper()
		var got []string
		for p, typ := range f.muted {
			if typ == esMutePathTargetPrefix {
				got = append(got, p)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("targets %v, want %v", got, want)
		}
	}
	checkTargets("/Volumes/B/", "/Volumes/C/")
	f.fail = map[string]bool{"mute": true, "unmute": true}
	if err := c.setTargets([]string{"/Volumes/D/"}); !errors.Is(err, errESCall) {
		t.Errorf("failed target change: %v", err)
	}
	f.fail = map[string]bool{}
	if err := c.setTargets([]string{"/Volumes/D/"}); err != nil {
		t.Fatal(err)
	}
	checkTargets("/Volumes/D/")

	if err := c.subscribe(); err != nil || !slices.Equal(f.events, []uint32{esEventAuthCreate, esEventAuthCopyfile}) {
		t.Errorf("subscribe: %v, events %v", err, f.events)
	}
	f.fail["subscribe"] = true
	if err := c.subscribe(); !errors.Is(err, errESCall) {
		t.Errorf("failed subscribe: %v", err)
	}

	m := newESMem(t)
	create := func(name string) unsafe.Pointer {
		msg, ev := m.message(esEventAuthCreate)
		poke(ev, esCreateDestType, uint32(esDestNewPath))
		poke(ev, esCreateFile, m.file("/Volumes/USB", 9, 1))
		m.token(ev, esCreateFilename, name)
		return msg
	}
	checkLast := func(n int, msg unsafe.Pointer, result uint32) {
		t.Helper()
		if len(f.answers) != n || f.released != n {
			t.Fatalf("%d answers, %d releases, want %d", len(f.answers), f.released, n)
		}
		if a := f.answers[n-1]; a != (esAnswer{msg, result, false}) {
			t.Errorf("answer %+v, want %d for %p", a, result, msg)
		}
	}

	// A notification and a nil message need no answer.
	notify := create("notify")
	poke(notify, esMsgActionType, uint32(1))
	c.onMessage(notify)
	c.onMessage(nil)
	if len(ids) != 0 || f.retained != 0 {
		t.Fatalf("a notification was handled: %v", ids)
	}

	denied, allowed := create("denied"), create("allowed")
	c.onMessage(denied)
	c.onMessage(allowed)
	if len(ids) != 2 || ids[0] == ids[1] || evs[0].Target != "/Volumes/USB/denied" || f.retained != 2 || len(f.answers) != 0 {
		t.Fatalf("held %v %+v", ids, evs)
	}
	c.respond(ids[0], false)
	checkLast(1, denied, esAuthDeny)
	c.respond(ids[0], true) // already answered
	checkLast(1, denied, esAuthDeny)
	failures := esRespondFailures.Load()
	f.fail["respond"] = true
	c.respond(ids[1], true)
	checkLast(2, allowed, esAuthAllow)
	if n := esRespondFailures.Load(); n != failures+1 {
		t.Errorf("%d failed answers counted", n-failures)
	}
	delete(f.fail, "respond")

	// A panic in the handler answers allow.
	panics := create("panic")
	c.onMessage(panics)
	checkLast(3, panics, esAuthAllow)

	// close answers what is still held, before deleting the client, once.
	left := create("left")
	c.onMessage(left)
	f.calls = nil
	c.close()
	checkLast(4, left, esAuthAllow)
	c.close()
	if want := []string{"unsubscribe", "respond", "delete"}; !slices.Equal(f.calls, want) {
		t.Errorf("close made %v, want %v", f.calls, want)
	}
}

// openSourceFixture opens a file for reading in the package folder: the
// system's temporary folder is one darwinOpenSources skips.
func openSourceFixture(t *testing.T) (string, *syscall.Stat_t) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if wd, err = filepath.EvalSymlinks(wd); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(wd, "opensources-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p := filepath.Join(dir, "source.txt")
	if err := os.WriteFile(p, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return p, fi.Sys().(*syscall.Stat_t)
}

func TestDarwinOpenSources(t *testing.T) {
	loadES(t)
	p, st := openSourceFixture(t)
	writeOnly, err := os.OpenFile(filepath.Join(filepath.Dir(p), "out.txt"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writeOnly.Close() }()
	find := func(srcs []SourceRef, path string) *SourceRef {
		for i := range srcs {
			if srcs[i].Path == path {
				return &srcs[i]
			}
		}
		return nil
	}
	none := func(string) bool { return false }

	srcs := darwinOpenSources(os.Getpid(), none, procMaxFDs)
	src := find(srcs, p)
	if src == nil {
		t.Fatalf("%s isn't among the open sources %+v", p, srcs)
	}
	if src.Dev != uint64(st.Dev) || src.Ino != st.Ino || src.At.IsZero() { // #nosec G115 -- a device number
		t.Errorf("source %+v, stat dev %d ino %d", src, st.Dev, st.Ino)
	}
	if find(srcs, writeOnly.Name()) != nil {
		t.Error("a file open for writing only is a source")
	}
	if got := darwinOpenSources(os.Getpid(), func(q string) bool { return q == p }, procMaxFDs); find(got, p) != nil {
		t.Error("a file on a destination is a source")
	}
	if got := darwinOpenSources(os.Getpid(), none, 0); len(got) != 0 {
		t.Errorf("limit 0 returned %d", len(got))
	}
	if got := darwinOpenSources(0, none, 1); got != nil {
		t.Errorf("pid 0: %v", got)
	}
}

func TestOpenSourceDarwin(t *testing.T) {
	p, st := openSourceFixture(t)
	src := SourceRef{Path: p, Dev: uint64(st.Dev), Ino: st.Ino} // #nosec G115 -- a device number
	f, id, err := openSourceDarwin(src)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if id.Ino != st.Ino || id.Size != int64(len("content")) {
		t.Errorf("identity %+v", id)
	}

	link := p + ".link"
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]SourceRef{
		"replaced": {Path: p, Dev: src.Dev, Ino: src.Ino + 1},
		"symlink":  {Path: link, Dev: src.Dev, Ino: src.Ino},
		"gone":     {Path: p + ".gone", Dev: src.Dev, Ino: src.Ino},
	} {
		if f, _, err := openSourceDarwin(bad); !errors.Is(err, errFileChanged) {
			_ = f.Close()
			t.Errorf("%s: %v", name, err)
		}
	}
}
