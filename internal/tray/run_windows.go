package tray

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	shell32 = windows.NewLazySystemDLL("shell32.dll")

	procRegisterClassExW              = user32.NewProc("RegisterClassExW")
	procCreateWindowExW               = user32.NewProc("CreateWindowExW")
	procDestroyWindow                 = user32.NewProc("DestroyWindow")
	procDefWindowProcW                = user32.NewProc("DefWindowProcW")
	procGetMessageW                   = user32.NewProc("GetMessageW")
	procTranslateMessage              = user32.NewProc("TranslateMessage")
	procDispatchMessageW              = user32.NewProc("DispatchMessageW")
	procPostMessageW                  = user32.NewProc("PostMessageW")
	procPostQuitMessage               = user32.NewProc("PostQuitMessage")
	procRegisterWindowMessageW        = user32.NewProc("RegisterWindowMessageW")
	procCreateIconFromResourceEx      = user32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon                   = user32.NewProc("DestroyIcon")
	procGetSystemMetrics              = user32.NewProc("GetSystemMetrics")
	procSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	procShellNotifyIconW              = shell32.NewProc("Shell_NotifyIconW")
)

const (
	wmDestroy     = 0x0002
	wmClose       = 0x0010
	wmContextMenu = 0x007B
	wmApp         = 0x8000
	msgTray       = wmApp + 1 // the icon's callback
	msgState      = wmApp + 2 // a new state is waiting

	ninSelect           = 0x0400
	ninKeySelect        = 0x0401
	ninBalloonUserClick = 0x0405

	nimAdd        = 0
	nimModify     = 1
	nimDelete     = 2
	nimSetVersion = 4
	nifMessage    = 0x01
	nifIcon       = 0x02
	nifTip        = 0x04
	nifShowTip    = 0x80
	nimVersion4   = 4

	smCxSmIcon = 49
	hwndMsg    = ^uintptr(2) // HWND_MESSAGE, (HWND)-3
	// dpiPerMonitorV2 is DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, (-4):
	// the icon is drawn at the tray's real size instead of scaled up.
	dpiPerMonitorV2 = ^uintptr(3)
)

type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GUIDItem         windows.GUID
	HBalloonIcon     uintptr
}

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
	_       uint32
}

// winTray is the icon's state. Everything but pending and the mutex belongs
// to the window's thread.
type winTray struct {
	hwnd           uintptr
	taskbarCreated uintptr
	open           func()
	size           int

	mu      sync.Mutex
	pending *State // the newest state from the pipe, nil once applied

	shown int // the count on the icon, 0 while it isn't added
	tip   string
	icon  uintptr
}

// The window procedure is one callback for the process (Windows allows a
// limited number); it reaches the one tray here.
var (
	theTray     *winTray
	wndProcOnce sync.Once
	wndProcPtr  uintptr
)

func run(states <-chan State, open func()) error {
	runtime.LockOSThread() // the window and its messages belong to this thread
	defer runtime.UnlockOSThread()
	if procSetProcessDpiAwarenessContext.Find() == nil {
		_, _, _ = procSetProcessDpiAwarenessContext.Call(dpiPerMonitorV2)
	}
	t := &winTray{open: open}
	sz, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	t.size = min(max(int(sz), 16), 64) // #nosec G115 -- a metric in pixels
	theTray = t

	name, _ := windows.UTF16PtrFromString("TaskbarCreated")
	t.taskbarCreated, _, _ = procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(name))) // #nosec G103 -- a string for the API

	wndProcOnce.Do(func() { wndProcPtr = windows.NewCallback(wndProc) })
	cls, _ := windows.UTF16PtrFromString("SentinelGoConsentTray")
	wc := wndClassEx{LpfnWndProc: wndProcPtr, LpszClassName: cls}
	wc.CbSize = uint32(unsafe.Sizeof(wc))                                // #nosec G115 -- a struct size
	r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))) // #nosec G103 -- a struct for the API
	if r == 0 && !errors.Is(err, windows.ERROR_CLASS_ALREADY_EXISTS) {
		return fmt.Errorf("RegisterClassEx: %w", err)
	}
	hwnd, _, err := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(cls)), 0, 0, 0, 0, 0, 0, hwndMsg, 0, 0, 0) // #nosec G103 -- a string for the API
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowEx: %w", err)
	}
	t.hwnd = hwnd

	go t.feed(states)

	var m winMsg
	for {
		r, _, err := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0) // #nosec G103 -- out-parameter
		switch int32(r) {                                                       // #nosec G115 -- a BOOL that is -1 on error
		case 0:
			return nil
		case -1:
			t.remove()
			return fmt.Errorf("GetMessage: %w", err)
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m))) // #nosec G103 -- the message
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m))) // #nosec G103 -- the message
	}
}

// feed hands each state to the window's thread, and closes the window when
// the pipe closes.
func (t *winTray) feed(states <-chan State) {
	for s := range states {
		t.mu.Lock()
		t.pending = &s
		t.mu.Unlock()
		_, _, _ = procPostMessageW.Call(t.hwnd, msgState, 0, 0)
	}
	_, _, _ = procPostMessageW.Call(t.hwnd, wmClose, 0, 0)
}

func wndProc(hwnd, msg, wp, lp uintptr) uintptr {
	t := theTray
	switch {
	case t == nil:
	case msg == msgState:
		t.mu.Lock()
		s := t.pending
		t.pending = nil
		t.mu.Unlock()
		if s != nil {
			t.apply(*s)
		}
		return 0
	case msg == msgTray:
		switch lp & 0xFFFF {
		case ninSelect, ninKeySelect, ninBalloonUserClick, wmContextMenu:
			t.open()
		}
		return 0
	case t.taskbarCreated != 0 && msg == t.taskbarCreated:
		// Explorer restarted and lost the icon: add it again.
		if n := t.shown; n > 0 {
			t.shown = 0
			t.apply(State{Count: n, Tooltip: t.tip})
		}
		return 0
	case msg == wmClose:
		t.remove()
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case msg == wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, msg, wp, lp)
	return r
}

func (t *winTray) data() notifyIconData {
	var d notifyIconData
	d.CbSize = uint32(unsafe.Sizeof(d)) // #nosec G115 -- a struct size
	d.HWnd = t.hwnd
	d.UID = 1
	return d
}

// shellNotifyIcon is Shell_NotifyIconW; a var so tests can stand in for
// the taskbar.
var shellNotifyIcon = func(op uintptr, d *notifyIconData) bool {
	r, _, _ := procShellNotifyIconW.Call(op, uintptr(unsafe.Pointer(d))) // #nosec G103 -- a struct for the API
	return r != 0
}

// apply shows s: adds, updates or removes the icon.
func (t *winTray) apply(s State) {
	if s.Count == 0 {
		t.remove()
		return
	}
	icon := t.icon
	if s.Count != t.shown || icon == 0 {
		if icon = makeIcon(t.size, s.Count); icon == 0 {
			return
		}
	}
	d := t.data()
	d.UFlags = nifMessage | nifIcon | nifTip | nifShowTip
	d.UCallbackMessage = msgTray
	d.HIcon = icon
	copyUTF16(d.SzTip[:], s.Tooltip)
	added := t.shown == 0
	ok := false
	if !added {
		ok = shellNotifyIcon(nimModify, &d)
		added = !ok // the icon went missing: add it again
	}
	if added {
		if ok = shellNotifyIcon(nimAdd, &d); ok {
			d.UVersion = nimVersion4
			shellNotifyIcon(nimSetVersion, &d)
		}
	}
	t.setIcon(icon)
	if !ok {
		t.shown = 0
		return
	}
	t.shown = s.Count
	t.tip = s.Tooltip
}

// setIcon keeps icon and frees the one it replaces.
func (t *winTray) setIcon(icon uintptr) {
	if t.icon != 0 && t.icon != icon {
		_, _, _ = procDestroyIcon.Call(t.icon)
	}
	t.icon = icon
}

func (t *winTray) remove() {
	if t.shown > 0 {
		d := t.data()
		shellNotifyIcon(nimDelete, &d)
		t.shown = 0
	}
	t.setIcon(0)
}

func copyUTF16(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

// makeIcon is the badge icon as an HICON, or 0.
func makeIcon(size, count int) uintptr {
	res := iconResource(size, count)
	h, _, _ := procCreateIconFromResourceEx.Call(uintptr(unsafe.Pointer(&res[0])), uintptr(len(res)), 1, 0x00030000, uintptr(size), uintptr(size), 0) // #nosec G103 G115 -- the resource bytes; a small size
	return h
}

// iconResource is Icon as an icon resource: a BITMAPINFOHEADER, 32-bit BGRA
// rows bottom-up with straight alpha, then an all-zero AND mask, which the
// alpha channel overrides.
func iconResource(size, count int) []byte {
	img := Icon(size, count)
	maskRow := ((size + 31) / 32) * 4
	res := make([]byte, 40, 40+size*size*4+maskRow*size)
	le := binary.LittleEndian
	le.PutUint32(res[0:], 40)
	le.PutUint32(res[4:], uint32(size))   // #nosec G115 -- a small size
	le.PutUint32(res[8:], uint32(size*2)) // #nosec G115 -- the XOR and AND halves
	le.PutUint16(res[12:], 1)
	le.PutUint16(res[14:], 32)
	for y := size - 1; y >= 0; y-- {
		for x := 0; x < size; x++ {
			i := img.PixOffset(x, y)
			r, g, b, a := unpremultiply(img.Pix[i], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3])
			res = append(res, b, g, r, a)
		}
	}
	return append(res, make([]byte, maskRow*size)...)
}
