package filedlp

// The macOS Endpoint Security client (#694), through purego: no cgo, no
// system extension. libEndpointSecurity calls the handler block on its own
// serial queue; the handler copies what the hook needs out of the message
// (esEvent), retains the message and returns. The answer comes later, from
// the hook's goroutines, with es_respond_auth_result, and the message is
// released then.
//
// Message layouts are read at fixed offsets, taken from the macOS 15.5 SDK
// headers (EndpointSecurity/ESMessage.h, ESTypes.h; sys/proc_info.h).
// es_layout_darwin_test.go checks every offset and constant here against
// the SDK on the build machine with clang. The fields read exist in every
// message version.
//
// Events, all AUTH, selected by inverted target-path muting (macOS 13+) so
// only those aimed at a monitored volume arrive:
//   - AUTH_CREATE: a file about to be created (or replaced) there;
//   - AUTH_COPYFILE: the copyfile syscall, which names the source.
//
// AUTH_CLONE is left out: a clone can't cross volumes, so its source is
// always on the destination already.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
	"golang.org/x/sys/unix"
)

const esLibPath = "/usr/lib/libEndpointSecurity.dylib"

// ESTypes.h.
const (
	esEventAuthCreate   = 44  // ES_EVENT_TYPE_AUTH_CREATE
	esEventAuthCopyfile = 109 // ES_EVENT_TYPE_AUTH_COPYFILE

	esActionAuth            = 0 // ES_ACTION_TYPE_AUTH
	esAuthAllow             = 0 // ES_AUTH_RESULT_ALLOW
	esAuthDeny              = 1 // ES_AUTH_RESULT_DENY
	esReturnSuccess         = 0 // ES_RETURN_SUCCESS
	esRespondSuccess        = 0 // ES_RESPOND_RESULT_SUCCESS
	esMutePathLiteral       = 1 // ES_MUTE_PATH_TYPE_LITERAL
	esMutePathTargetPrefix  = 2 // ES_MUTE_PATH_TYPE_TARGET_PREFIX
	esMuteInvertTargetPaths = 2 // ES_MUTE_INVERSION_TYPE_TARGET_PATH
	esDestExistingFile      = 0 // ES_DESTINATION_TYPE_EXISTING_FILE
	esDestNewPath           = 1 // ES_DESTINATION_TYPE_NEW_PATH
)

// Offsets in ESMessage.h's structs (LP64, both architectures).
const (
	// es_message_t
	esMsgDeadline   = 32
	esMsgProcess    = 40
	esMsgActionType = 56
	esMsgEventType  = 96
	esMsgEvent      = 104
	// es_process_t; audit_token_t is 8 uint32 (auid, euid, egid, ruid, rgid,
	// pid, asid, pidversion): the real uid, who ran it, as on Linux
	esProcRUID       = 12
	esProcPID        = 20
	esProcIsPlatform = 52
	esProcExecutable = 112
	// es_file_t
	esFilePath      = 0
	esFileTruncated = 16
	esFileStat      = 24 // struct stat: st_dev (int32) at 0, st_ino at 8
	// es_string_token_t
	esTokLength = 0
	esTokData   = 8
	// es_event_create_t
	esCreateDestType = 0
	esCreateFile     = 8 // existing_file, or new_path.dir
	esCreateFilename = 16
	// es_event_copyfile_t
	esCopySource     = 0
	esCopyTargetFile = 8
	esCopyTargetDir  = 16
	esCopyTargetName = 24

	esMaxString = 1 << 16
)

// sys/proc_info.h, for a process's open files.
const (
	procPidListFDs         = 1    // PROC_PIDLISTFDS
	procPidFDVnodePathInfo = 2    // PROC_PIDFDVNODEPATHINFO
	proxFDTypeVnode        = 1    // PROX_FDTYPE_VNODE
	procFDInfoSize         = 8    // struct proc_fdinfo
	vnodeFDInfoPathSize    = 1200 // struct vnode_fdinfowithpath
	vnodeOpenFlags         = 0    // pfi.fi_openflags
	vnodeStatDev           = 24   // pvip.vip_vi.vi_stat.vst_dev
	vnodeStatMode          = 28   // .vst_mode
	vnodeStatIno           = 32   // .vst_ino
	vnodePath              = 176  // pvip.vip_path
	procFRead              = 0x1  // FREAD in fi_openflags
	procMaxFDs             = 4096
)

var (
	esLoadOnce   sync.Once
	esLoadReason string

	esNewClientFn        func(client *uintptr, handler uintptr) int32
	esSubscribeFn        func(client uintptr, events *uint32, n uint32) int32
	esUnsubscribeAllFn   func(client uintptr) int32
	esRespondAuthFn      func(client uintptr, msg unsafe.Pointer, result uint32, cache bool) int32
	esRetainMessageFn    func(msg unsafe.Pointer)
	esReleaseMessageFn   func(msg unsafe.Pointer)
	esMutePathFn         func(client uintptr, path string, typ uint32) int32
	esUnmutePathFn       func(client uintptr, path string, typ uint32) int32
	esUnmuteAllTargetsFn func(client uintptr) int32
	esInvertMutingFn     func(client uintptr, typ uint32) int32
	esDeleteClientFn     func(client uintptr) int32
	machAbsoluteTimeFn   func() uint64
	machTimebaseInfoFn   func(info *[2]uint32) int32
	procPidinfoFn        func(pid, flavor int32, arg uint64, buf unsafe.Pointer, size int32) int32
	procPidfdinfoFn      func(pid, fd, flavor int32, buf unsafe.Pointer, size int32) int32
	machNumer, machDenom uint64
	errESCall            = errors.New("an Endpoint Security call failed")
	esRespondFailures    atomic.Uint64
)

// esLoad binds the library once; "" or the failure reason.
func esLoad() string {
	esLoadOnce.Do(func() { esLoadReason = esBind() })
	return esLoadReason
}

func esBind() string {
	es, err := purego.Dlopen(esLibPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		log.Printf("DLP: Endpoint Security: %v", err)
		return esReasonError
	}
	sys, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		log.Printf("DLP: Endpoint Security: libSystem: %v", err)
		return esReasonError
	}
	// RegisterLibFunc panics on a missing symbol; look each up first.
	bind := func(fn any, lib uintptr, name string) bool {
		p, err := purego.Dlsym(lib, name)
		if err != nil || p == 0 {
			return false
		}
		purego.RegisterFunc(fn, p)
		return true
	}
	for _, b := range []struct {
		fn   any
		lib  uintptr
		name string
	}{
		{&esNewClientFn, es, "es_new_client"},
		{&esSubscribeFn, es, "es_subscribe"},
		{&esUnsubscribeAllFn, es, "es_unsubscribe_all"},
		{&esRespondAuthFn, es, "es_respond_auth_result"},
		{&esRetainMessageFn, es, "es_retain_message"},
		{&esReleaseMessageFn, es, "es_release_message"},
		{&esMutePathFn, es, "es_mute_path"},
		{&esUnmutePathFn, es, "es_unmute_path"},
		{&esDeleteClientFn, es, "es_delete_client"},
		{&machAbsoluteTimeFn, sys, "mach_absolute_time"},
		{&machTimebaseInfoFn, sys, "mach_timebase_info"},
		{&procPidinfoFn, sys, "proc_pidinfo"},
		{&procPidfdinfoFn, sys, "proc_pidfdinfo"},
	} {
		if !bind(b.fn, b.lib, b.name) {
			log.Printf("DLP: Endpoint Security: %s is missing", b.name)
			return esReasonError
		}
	}
	// Target-path muting and its inversion came with macOS 13.
	if !bind(&esInvertMutingFn, es, "es_invert_muting") || !bind(&esUnmuteAllTargetsFn, es, "es_unmute_all_target_paths") {
		return esReasonTooOld
	}
	var tb [2]uint32
	if machTimebaseInfoFn(&tb) != 0 || tb[0] == 0 || tb[1] == 0 {
		return esReasonError
	}
	machNumer, machDenom = uint64(tb[0]), uint64(tb[1])
	return ""
}

// darwinES is one Endpoint Security client.
type darwinES struct {
	client uintptr
	block  objc.Block
	handle func(id int, ev esEvent)

	mu      sync.Mutex
	held    map[int]unsafe.Pointer // id → retained message
	targets map[string]bool
	closed  bool
	next    atomic.Int64
}

// startDarwinES creates a client that selects nothing yet: muting is
// inverted for target paths (only the prefixes setTargets adds are
// delivered) and our own executable (the daemon, its scan workers and
// session helpers) is muted. The header asks for the inversion before any
// AUTH subscription, so subscribe comes last. reason is set when it fails.
func startDarwinES(self string, handle func(id int, ev esEvent)) (c *darwinES, reason string) {
	if r := esLoad(); r != "" {
		return nil, r
	}
	c = &darwinES{handle: handle, held: map[int]unsafe.Pointer{}, targets: map[string]bool{}}
	c.block = objc.NewBlock(func(_ objc.Block, _, msg unsafe.Pointer) { c.onMessage(msg) })
	var client uintptr
	if r := esNewClientFn(&client, uintptr(c.block)); r != esNewClientSuccess || client == 0 {
		c.block.Release()
		return nil, esClientReason(int(r))
	}
	c.client = client
	if esUnmuteAllTargetsFn(client) != esReturnSuccess || esInvertMutingFn(client, esMuteInvertTargetPaths) != esReturnSuccess {
		c.deleteClient()
		return nil, esReasonError
	}
	if self != "" && esMutePathFn(client, self, esMutePathLiteral) != esReturnSuccess {
		log.Printf("DLP: Endpoint Security: couldn't mute the agent's own processes")
	}
	return c, ""
}

// setTargets selects the events aimed under prefixes (and no others).
func (c *darwinES) setTargets(prefixes []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	want := map[string]bool{}
	for _, p := range prefixes {
		want[p] = true
	}
	var failed error
	for p := range c.targets {
		if !want[p] {
			if esUnmutePathFn(c.client, p, esMutePathTargetPrefix) != esReturnSuccess {
				failed = fmt.Errorf("unselect a volume: %w", errESCall)
				continue
			}
			delete(c.targets, p)
		}
	}
	for p := range want {
		if !c.targets[p] {
			if esMutePathFn(c.client, p, esMutePathTargetPrefix) != esReturnSuccess {
				failed = fmt.Errorf("select a volume: %w", errESCall)
				continue
			}
			c.targets[p] = true
		}
	}
	return failed
}

func (c *darwinES) subscribe() error {
	events := [...]uint32{esEventAuthCreate, esEventAuthCopyfile}
	if esSubscribeFn(c.client, &events[0], uint32(len(events))) != esReturnSuccess {
		return fmt.Errorf("subscribe: %w", errESCall)
	}
	return nil
}

// onMessage is the handler block, on ES's queue. A panic here would take
// the agent down, so it answers allow instead.
func (c *darwinES) onMessage(msg unsafe.Pointer) {
	if msg == nil || *(*uint32)(unsafe.Add(msg, esMsgActionType)) != esActionAuth {
		return // a notification: nothing to answer
	}
	esRetainMessageFn(msg)
	id := int(c.next.Add(1))
	c.mu.Lock()
	c.held[id] = msg
	c.mu.Unlock()
	defer func() {
		if recover() != nil {
			c.respond(id, true)
		}
	}()
	c.handle(id, parseESMessage(msg))
}

// respond answers id and releases its message; a second answer for the
// same id does nothing.
func (c *darwinES) respond(id int, allow bool) {
	c.mu.Lock()
	msg, ok := c.held[id]
	delete(c.held, id)
	c.mu.Unlock()
	if !ok {
		return
	}
	result := uint32(esAuthAllow)
	if !allow {
		result = esAuthDeny
	}
	if esRespondAuthFn(c.client, msg, result, false) != esRespondSuccess {
		esRespondFailures.Add(1)
	}
	esReleaseMessageFn(msg)
}

// close unsubscribes, answers anything still held (nothing should be: the
// hook stopped first) and deletes the client.
func (c *darwinES) close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()
	_ = esUnsubscribeAllFn(c.client)
	c.mu.Lock()
	ids := make([]int, 0, len(c.held))
	for id := range c.held {
		ids = append(ids, id)
	}
	c.mu.Unlock()
	for _, id := range ids {
		c.respond(id, true)
	}
	c.deleteClient()
}

func (c *darwinES) deleteClient() {
	_ = esDeleteClientFn(c.client)
	c.block.Release()
}

// parseESMessage copies an AUTH message's event. Fields it can't read
// leave the event without a target, which is answered allow.
func parseESMessage(msg unsafe.Pointer) esEvent {
	ev := esEvent{Remaining: esRemaining(*(*uint64)(unsafe.Add(msg, esMsgDeadline)))}
	if proc := *(*unsafe.Pointer)(unsafe.Add(msg, esMsgProcess)); proc != nil {
		ev.PID = int(*(*int32)(unsafe.Add(proc, esProcPID)))
		ev.UID = *(*uint32)(unsafe.Add(proc, esProcRUID))
		ev.Platform = *(*bool)(unsafe.Add(proc, esProcIsPlatform))
		ev.Exe, _, _ = esFile(*(*unsafe.Pointer)(unsafe.Add(proc, esProcExecutable)))
	}
	e := unsafe.Add(msg, esMsgEvent)
	switch *(*uint32)(unsafe.Add(msg, esMsgEventType)) {
	case esEventAuthCreate:
		ev.Kind = esCreate
		f := *(*unsafe.Pointer)(unsafe.Add(e, esCreateFile))
		switch *(*uint32)(unsafe.Add(e, esCreateDestType)) {
		case esDestExistingFile:
			ev.Target, _, _ = esFile(f)
			ev.Existing = true
		case esDestNewPath:
			dir, _, _ := esFile(f)
			ev.Target = esJoin(dir, esToken(unsafe.Add(e, esCreateFilename)))
		}
	case esEventAuthCopyfile:
		ev.Kind = esCopyfile
		ev.Source, ev.SourceDev, ev.SourceIno = esFile(*(*unsafe.Pointer)(unsafe.Add(e, esCopySource)))
		if tf := *(*unsafe.Pointer)(unsafe.Add(e, esCopyTargetFile)); tf != nil {
			ev.Target, _, _ = esFile(tf)
			ev.Existing = true
		} else {
			dir, _, _ := esFile(*(*unsafe.Pointer)(unsafe.Add(e, esCopyTargetDir)))
			ev.Target = esJoin(dir, esToken(unsafe.Add(e, esCopyTargetName)))
		}
	}
	return ev
}

// esFile reads an es_file_t: its path ("" when nil or truncated), device
// and inode.
func esFile(f unsafe.Pointer) (string, uint64, uint64) {
	if f == nil || *(*bool)(unsafe.Add(f, esFileTruncated)) {
		return "", 0, 0
	}
	st := unsafe.Add(f, esFileStat)
	return esToken(unsafe.Add(f, esFilePath)), uint64(*(*int32)(st)), *(*uint64)(unsafe.Add(st, 8)) // #nosec G115 -- a device number, as Stat_t.Dev converts
}

// esToken copies an es_string_token_t (not NUL-terminated).
func esToken(tok unsafe.Pointer) string {
	n := *(*uint64)(unsafe.Add(tok, esTokLength))
	data := *(*unsafe.Pointer)(unsafe.Add(tok, esTokData))
	if data == nil || n == 0 || n > esMaxString {
		return ""
	}
	return string(unsafe.Slice((*byte)(data), n))
}

// esJoin is dir/name, or "" when either is missing or name isn't one name.
func esJoin(dir, name string) string {
	if dir == "" || name == "" || strings.ContainsRune(name, '/') || name == "." || name == ".." {
		return ""
	}
	return strings.TrimSuffix(dir, "/") + "/" + name
}

// esRemaining is the time left before deadline (Mach absolute time).
func esRemaining(deadline uint64) time.Duration {
	now := machAbsoluteTimeFn()
	if deadline <= now {
		return 0
	}
	ticks := deadline - now
	return time.Duration(ticks / machDenom * machNumer) // #nosec G115 -- a deadline minutes away at most
}

// darwinOpenSources are the regular files pid has open for reading that may
// be user data and aren't on a destination, through libproc (macOS has no
// /proc): the candidates for what a copy program is about to write.
func darwinOpenSources(pid int, isDest func(string) bool, limit int) []SourceRef {
	if procPidinfoFn == nil || pid <= 0 {
		return nil
	}
	p := int32(pid) // #nosec G115 -- a pid
	n := procPidinfoFn(p, procPidListFDs, 0, nil, 0)
	if n <= 0 {
		return nil
	}
	buf := make([]byte, min(int(n)/procFDInfoSize+16, procMaxFDs)*procFDInfoSize)
	n = procPidinfoFn(p, procPidListFDs, 0, unsafe.Pointer(&buf[0]), int32(len(buf))) // #nosec G115 -- bounded above
	if n <= 0 {
		return nil
	}
	now := time.Now()
	var out []SourceRef
	for off := 0; off+procFDInfoSize <= int(n) && len(out) < limit; off += procFDInfoSize {
		fd := int32(binary.NativeEndian.Uint32(buf[off:]))                        // #nosec G115 -- the kernel's signed fd
		if binary.NativeEndian.Uint32(buf[off+4:]) != proxFDTypeVnode || fd < 0 { // not a file
			continue
		}
		if src, ok := darwinReadSource(p, fd); ok && macCandidatePath(src.Path) && !isDest(src.Path) {
			src.At = now
			out = append(out, src)
		}
	}
	return out
}

// darwinReadSource is the regular file pid has open for reading as fd.
func darwinReadSource(pid, fd int32) (SourceRef, bool) {
	var vi [vnodeFDInfoPathSize]byte
	if procPidfdinfoFn(pid, fd, procPidFDVnodePathInfo, unsafe.Pointer(&vi[0]), vnodeFDInfoPathSize) != vnodeFDInfoPathSize {
		return SourceRef{}, false
	}
	if binary.NativeEndian.Uint32(vi[vnodeOpenFlags:])&procFRead == 0 ||
		binary.NativeEndian.Uint16(vi[vnodeStatMode:])&unix.S_IFMT != unix.S_IFREG {
		return SourceRef{}, false
	}
	path := vi[vnodePath:]
	if i := indexByte(path, 0); i >= 0 {
		path = path[:i]
	}
	dev := int32(binary.NativeEndian.Uint32(vi[vnodeStatDev:]))                                                      // #nosec G115 -- st_dev is signed in struct stat
	return SourceRef{Path: string(path), Dev: uint64(dev), Ino: binary.NativeEndian.Uint64(vi[vnodeStatIno:])}, true // #nosec G115 -- as Stat_t.Dev converts
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// openSourceDarwin reopens a source, read-only and without following a
// symlink, and checks it is still the same file.
func openSourceDarwin(src SourceRef) (*os.File, Identity, error) {
	fd, err := unix.Open(src.Path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, Identity{}, errFileChanged
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || uint64(st.Dev) != src.Dev || st.Ino != src.Ino || st.Flags&sfDataless != 0 { // #nosec G115 -- a device number
		_ = unix.Close(fd)
		return nil, Identity{}, errFileChanged
	}
	f := os.NewFile(uintptr(fd), filepath.Base(src.Path))                                                                         // #nosec G115 -- a descriptor
	return f, Identity{Dev: uint64(st.Dev), Ino: st.Ino, Size: st.Size, ModTime: st.Mtim.Nano(), ChangeTime: st.Ctim.Nano()}, nil // #nosec G115 -- a device number
}
