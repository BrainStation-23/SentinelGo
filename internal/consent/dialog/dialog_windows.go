//go:build windows

package dialog

import (
	"context"
	"encoding/binary"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// available: Windows always has the dialog (the Task Dialog, comctl32 v6).
func available() bool { return true }

// formProcAttr starts the PowerShell that shows the script viewer without a
// console window (CREATE_NO_WINDOW). It must not set HideWindow: that passes
// SW_HIDE in STARTUPINFO, which Windows applies to the process's first
// window, and with no console that is the form itself, so it would never be
// seen (#593).
func formProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}

// Task Dialog values (commctrl.h).
const (
	tdfEnableHyperlinks        = 0x0001
	tdfAllowDialogCancellation = 0x0008
	tdfUseCommandLinks         = 0x0010
	tdfSizeToContent           = 0x01000000

	tdnCreated          = 0
	tdnHyperlinkClicked = 3
	tdnDestroyed        = 5

	tdmClickButton = 0x0400 + 102 // WM_USER + 102

	idCancel = 2
	idAllow  = 100
	idDeny   = 101
	// A message's buttons are idFirstMessageButton + their index.
	idFirstMessageButton = 200

	// Main icons are MAKEINTRESOURCE values. The banner shield (yellow band,
	// as Windows uses for security prompts) has been in comctl32 since
	// Vista but isn't in the SDK headers; the plain shield is the fallback.
	iconSecurityWarning = 0xFFFA // MAKEINTRESOURCE(-6)
	iconShield          = 0xFFFC // TD_SHIELD_ICON
	iconInformation     = 0xFFFD // TD_INFORMATION_ICON
	iconError           = 0xFFFE // TD_ERROR_ICON
	iconWarning         = 0xFFFF // TD_WARNING_ICON
)

// tdButton is one TASKDIALOG_BUTTON.
type tdButton struct {
	id   uint32
	text string
}

// tdSpec is one Task Dialog: its text, buttons and icons.
type tdSpec struct {
	Instruction string
	Content     string
	Expanded    string // "" hides Details
	Footer      string
	FooterIcon  uintptr
	Buttons     []tdButton
	Default     uint32
	Flags       uint32
	// Icons are tried in order: a main icon an older comctl32 lacks fails
	// the dialog, and the next one is used.
	Icons []uintptr
}

// consentSpec is the consent dialog: Allow and Deny as command links, Deny
// the default so Enter never allows, and the security banner icon.
func consentSpec(t tdText) tdSpec {
	return tdSpec{
		Instruction: t.Instruction, Content: t.Content, Expanded: t.Expanded,
		Footer: t.Footer, FooterIcon: iconInformation,
		Buttons: []tdButton{{idAllow, t.Allow}, {idDeny, t.Deny}},
		Default: idDeny,
		Flags:   tdfEnableHyperlinks | tdfAllowDialogCancellation | tdfUseCommandLinks | tdfSizeToContent,
		Icons:   []uintptr{iconSecurityWarning, iconShield},
	}
}

// messageSpec is an admin's message (#600): the title as the main
// instruction, the body as content, the level's icon and m's buttons as
// plain push buttons, the first the default. Links are off, so the text is
// shown exactly as written.
func messageSpec(m Msg) tdSpec {
	icon := map[string]uintptr{LevelInfo: iconInformation, LevelWarning: iconWarning, LevelError: iconError}[m.Level]
	if icon == 0 {
		icon = iconInformation
	}
	s := tdSpec{
		Instruction: clipTo(m.Title, maxField), Content: m.Body,
		Default: idFirstMessageButton,
		Flags:   tdfAllowDialogCancellation | tdfSizeToContent,
		Icons:   []uintptr{icon},
	}
	for i, b := range m.Buttons {
		s.Buttons = append(s.Buttons, tdButton{uint32(idFirstMessageButton + i), b}) // #nosec G115 -- at most 2 buttons
	}
	return s
}

// Show asks the owner with the native Task Dialog in the helper's (the
// user's) session and returns ChoiceAllow, ChoiceDeny or ChoiceDismiss.
// View the script opens the read-only viewer; it closes with the dialog.
func Show(ctx context.Context, a Ask) (string, error) {
	vctx, stopViewer := context.WithCancel(ctx)
	v := &viewer{ctx: vctx, a: a}
	defer func() { stopViewer(); v.wait() }()

	pressed, err := showTaskDialog(ctx, consentSpec(taskDialogText(a)), v.open)
	if err != nil {
		return "", err
	}
	switch pressed {
	case idAllow:
		return ChoiceAllow, nil
	case idDeny:
		return ChoiceDeny, nil
	}
	return ChoiceDismiss, nil // closed, or timed out: asked again later
}

// showMessage shows m in a Task Dialog with the level's icon and m's
// buttons, the first the default. It returns the clicked button's label, ""
// when the dialog was closed, and ErrNoAnswer when ctx closed it.
func showMessage(ctx context.Context, m Msg) (string, error) {
	pressed, err := showTaskDialog(ctx, messageSpec(m), nil)
	if err != nil {
		return "", err
	}
	if i := int(pressed) - idFirstMessageButton; i >= 0 && i < len(m.Buttons) {
		return m.Buttons[i], nil // a click wins, even one as the timeout ends
	}
	if ctx.Err() != nil {
		return "", ErrNoAnswer
	}
	return "", nil
}

// showTaskDialog shows s on a thread of its own and returns the button
// pressed (idCancel when it was closed). When ctx ends first it closes the
// dialog as Cancel and waits for it; the caller checks ctx. onLink, if set,
// runs when the dialog's link is clicked.
func showTaskDialog(ctx context.Context, s tdSpec, onLink func()) (int32, error) {
	proc, actx, err := taskDialog()
	if err != nil {
		return 0, err
	}
	if onLink == nil {
		onLink = func() { /* no link: links are off in such a dialog */ }
	}
	st := &tdState{onLink: onLink}
	id := dialogIDs.Add(1)
	dialogs.Store(id, st)
	defer dialogs.Delete(id)

	type result struct {
		pressed int32
		err     error
	}
	done := make(chan result, 1)
	go func() {
		// The dialog's window lives on this thread. The goroutine exits
		// locked, so Go retires the thread with it.
		runtime.LockOSThread()
		pressed, err := runTaskDialog(proc, actx, s, id)
		done <- result{pressed, err}
	}()

	select {
	case r := <-done:
		return r.pressed, r.err
	case <-ctx.Done():
	}
	// Timed out: close the dialog (as Cancel) and wait for it.
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if h := st.hwnd.Load(); h != 0 {
			_, _, _ = procPostMessageW.Call(h, tdmClickButton, idCancel, 0)
		}
		select {
		case r := <-done:
			return r.pressed, r.err
		case <-tick.C:
		}
	}
}

// tdState is one open dialog, found from its callback by id.
type tdState struct {
	hwnd   atomic.Uintptr
	onLink func()
}

var (
	dialogs   sync.Map // uintptr id → *tdState
	dialogIDs atomic.Uintptr
	// One callback for every dialog: Windows callbacks made by
	// syscall.NewCallback are never freed, so they mustn't be per dialog.
	tdCallback = syscall.NewCallback(taskDialogCallback)
)

func taskDialogCallback(hwnd, msg, _, _, ref uintptr) uintptr {
	v, ok := dialogs.Load(ref)
	if !ok {
		return 0
	}
	st := v.(*tdState)
	switch msg {
	case tdnCreated:
		st.hwnd.Store(hwnd)
		bringToFront(hwnd)
	case tdnDestroyed:
		st.hwnd.Store(0)
	case tdnHyperlinkClicked:
		// The only link is ours (taskDialogText makes server text unable to
		// open one), so the target needn't be read.
		st.onLink()
	}
	return 0 // S_OK
}

var (
	user32                       = windows.NewLazySystemDLL("user32.dll")
	procSetWindowPos             = user32.NewProc("SetWindowPos")
	procPostMessageW             = user32.NewProc("PostMessageW")
	procSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	procSetThreadDpiAwarenessCtx = user32.NewProc("SetThreadDpiAwarenessContext")
	kernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procCreateActCtxW            = kernel32.NewProc("CreateActCtxW")
	procActivateActCtx           = kernel32.NewProc("ActivateActCtx")
	procDeactivateActCtx         = kernel32.NewProc("DeactivateActCtx")
)

// bringToFront keeps the dialog above other windows, as the WinForms dialog
// did (TopMost): a prompt the owner can't see is no prompt.
func bringToFront(hwnd uintptr) {
	const swpNoSize, swpNoMove = 0x0001, 0x0002
	hwndTopmost := ^uintptr(0) // HWND_TOPMOST, (HWND)-1
	_, _, _ = procSetWindowPos.Call(hwnd, hwndTopmost, 0, 0, 0, 0, swpNoSize|swpNoMove)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
}

// actCtx is ACTCTXW.
type actCtx struct {
	cbSize                 uint32
	dwFlags                uint32
	lpSource               *uint16
	wProcessorArchitecture uint16
	wLangID                uint16
	lpAssemblyDirectory    *uint16
	lpResourceName         uintptr
	lpApplicationName      *uint16
	hModule                uintptr
}

var (
	tdOnce sync.Once
	tdProc uintptr
	tdActx uintptr
	tdErr  error
)

// taskDialog finds TaskDialogIndirect, which only Common Controls v6 has.
// The binary's manifest doesn't ask for v6, so an activation context from
// the manifest Windows ships in shell32.dll (resource 124) loads it, without
// touching the rest of the process.
func taskDialog() (proc, actx uintptr, err error) {
	tdOnce.Do(func() {
		sys, err := windows.GetSystemDirectory()
		if err != nil {
			tdErr = err
			return
		}
		src, err := windows.UTF16PtrFromString(sys + `\shell32.dll`)
		if err != nil {
			tdErr = err
			return
		}
		const actctxFlagResourceNameValid = 0x008
		ac := actCtx{dwFlags: actctxFlagResourceNameValid, lpSource: src, lpResourceName: 124}
		ac.cbSize = uint32(unsafe.Sizeof(ac))
		h, _, e := procCreateActCtxW.Call(uintptr(unsafe.Pointer(&ac)))
		if h == uintptr(windows.InvalidHandle) {
			tdErr = fmt.Errorf("common controls v6: %w", e)
			return
		}
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		var cookie uintptr
		if r, _, e := procActivateActCtx.Call(h, uintptr(unsafe.Pointer(&cookie))); r == 0 {
			tdErr = fmt.Errorf("common controls v6: %w", e)
			return
		}
		defer func() { _, _, _ = procDeactivateActCtx.Call(0, cookie) }()
		m, err := windows.LoadLibraryEx("comctl32.dll", 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
		if err != nil {
			tdErr = fmt.Errorf("common controls v6: %w", err)
			return
		}
		p, err := windows.GetProcAddress(m, "TaskDialogIndirect")
		if err != nil {
			tdErr = fmt.Errorf("common controls v6 not available: %w", err)
			return
		}
		tdProc, tdActx = p, h
	})
	return tdProc, tdActx, tdErr
}

// runTaskDialog shows the dialog on the calling (locked) thread and returns
// the button pressed.
func runTaskDialog(proc, actx uintptr, s tdSpec, id uintptr) (int32, error) {
	if procSetThreadDpiAwarenessCtx.Find() == nil {
		// Per-monitor v2, so text is sharp on scaled displays even in a
		// process without the agent's manifest.
		_, _, _ = procSetThreadDpiAwarenessCtx.Call(^uintptr(3)) // (DPI_AWARENESS_CONTEXT)-4
	}
	var cookie uintptr
	if r, _, e := procActivateActCtx.Call(actx, uintptr(unsafe.Pointer(&cookie))); r == 0 {
		return 0, fmt.Errorf("common controls v6: %w", e)
	}
	defer func() { _, _, _ = procDeactivateActCtx.Call(0, cookie) }()

	var err error
	for _, icon := range s.Icons {
		cfg := buildConfig(s, icon, id)
		var pressed int32
		hr, _, _ := syscall.SyscallN(proc, uintptr(unsafe.Pointer(&cfg.b[0])), uintptr(unsafe.Pointer(&pressed)), 0, 0)
		runtime.KeepAlive(cfg)
		if hr == 0 {
			return pressed, nil
		}
		err = fmt.Errorf("TaskDialogIndirect: HRESULT %#x", uint32(hr))
	}
	return 0, err
}

// taskDialogConfig is a TASKDIALOGCONFIG as bytes: commctrl.h declares it
// with pack(1), which a Go struct can't express. strs keeps the strings it
// points to alive.
type taskDialogConfig struct {
	b       []byte
	buttons []byte
	strs    [][]uint16
}

func (c *taskDialogConfig) u32(buf *[]byte, v uint32) {
	*buf = binary.LittleEndian.AppendUint32(*buf, v)
}

func (c *taskDialogConfig) ptr(buf *[]byte, v uintptr) {
	if unsafe.Sizeof(v) == 8 {
		*buf = binary.LittleEndian.AppendUint64(*buf, uint64(v))
	} else {
		*buf = binary.LittleEndian.AppendUint32(*buf, uint32(v))
	}
}

func (c *taskDialogConfig) str(s string) uintptr {
	if s == "" {
		return 0
	}
	u, err := windows.UTF16FromString(s)
	if err != nil { // a NUL in server text: drop it rather than fail
		u, _ = windows.UTF16FromString(stripNUL(s))
	}
	c.strs = append(c.strs, u)
	return uintptr(unsafe.Pointer(&u[0]))
}

func stripNUL(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r != 0 {
			out = append(out, r)
		}
	}
	return string(out)
}

// buildConfig lays out TASKDIALOGCONFIG field by field, in commctrl.h order.
func buildConfig(s tdSpec, icon, id uintptr) *taskDialogConfig {
	c := &taskDialogConfig{}
	// TASKDIALOG_BUTTON {int nButtonID; PCWSTR pszButtonText;}
	for _, btn := range s.Buttons {
		c.u32(&c.buttons, btn.id)
		c.ptr(&c.buttons, c.str(btn.text))
	}
	var pButtons uintptr
	if len(c.buttons) > 0 {
		pButtons = uintptr(unsafe.Pointer(&c.buttons[0]))
	}
	var expandedText, expandLabel, collapseLabel uintptr
	if s.Expanded != "" {
		expandedText, expandLabel, collapseLabel = c.str(s.Expanded), c.str("Hide details"), c.str("Details")
	}
	var footerIcon uintptr
	if s.Footer != "" {
		footerIcon = s.FooterIcon
	}
	b := &c.b
	c.u32(b, 0) // cbSize, set below
	c.ptr(b, 0) // hwndParent
	c.ptr(b, 0) // hInstance
	c.u32(b, s.Flags)
	c.u32(b, 0)                      // dwCommonButtons
	c.ptr(b, c.str(windowTitle))     // pszWindowTitle
	c.ptr(b, icon)                   // pszMainIcon
	c.ptr(b, c.str(s.Instruction))   // pszMainInstruction
	c.ptr(b, c.str(s.Content))       // pszContent
	c.u32(b, uint32(len(s.Buttons))) // #nosec G115 -- cButtons: a handful
	c.ptr(b, pButtons)               // pButtons
	c.u32(b, s.Default)              // nDefaultButton
	c.u32(b, 0)                      // cRadioButtons
	c.ptr(b, 0)                      // pRadioButtons
	c.u32(b, 0)                      // nDefaultRadioButton
	c.ptr(b, 0)                      // pszVerificationText
	c.ptr(b, expandedText)           // pszExpandedInformation
	c.ptr(b, expandLabel)            // pszExpandedControlText
	c.ptr(b, collapseLabel)          // pszCollapsedControlText
	c.ptr(b, footerIcon)             // pszFooterIcon
	c.ptr(b, c.str(s.Footer))        // pszFooter
	c.ptr(b, tdCallback)             // pfCallback
	c.ptr(b, id)                     // lpCallbackData
	c.u32(b, 0)                      // cxWidth: Windows picks
	binary.LittleEndian.PutUint32(c.b, uint32(len(c.b)))
	return c
}
