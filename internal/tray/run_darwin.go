package tray

import (
	"fmt"
	"os"
	"sync"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// The menu bar item, through AppKit with purego (no cgo): an NSStatusItem
// whose button shows a shield symbol and the count, with the tooltip. A
// click sends the button's action to a small Objective-C class registered
// here. AppKit runs on the main thread: `sentinelgo consent-tray` locks it
// in package main's init, and Run runs [NSApp run] there.

const (
	nsApplicationActivationPolicyAccessory = 1  // no Dock icon, no menu
	nsVariableStatusItemLength             = -1 // the button's own width
	nsImageLeft                            = 2  // symbol left of the title
)

var (
	selAlloc, selInit, selNew, selRelease                          objc.SEL
	selSharedApplication, selSetActivationPolicy, selRun           objc.SEL
	selSystemStatusBar, selStatusItemWithLength, selRetain         objc.SEL
	selButton, selSetTitle, selSetToolTip, selSetImage             objc.SEL
	selSetImagePosition, selSetTarget, selSetAction, selSetVisible objc.SEL
	selSymbolImage, selSetTemplate, selStringWithUTF8              objc.SEL
	selPerformOnMain, selClicked, selRefresh                       objc.SEL
)

// macTray is the item's state. pending crosses from the pipe's goroutine to
// the main thread; the rest is the main thread's.
type macTray struct {
	open func()

	mu      sync.Mutex
	pending *State

	button objc.ID
	item   objc.ID
}

var theMacTray *macTray

func run(states <-chan State, open func()) error {
	if _, err := purego.Dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", purego.RTLD_GLOBAL|purego.RTLD_NOW); err != nil {
		return fmt.Errorf("load AppKit: %w", err)
	}
	for _, s := range []struct {
		sel  *objc.SEL
		name string
	}{
		{&selAlloc, "alloc"}, {&selInit, "init"}, {&selNew, "new"}, {&selRelease, "release"},
		{&selSharedApplication, "sharedApplication"}, {&selSetActivationPolicy, "setActivationPolicy:"}, {&selRun, "run"},
		{&selSystemStatusBar, "systemStatusBar"}, {&selStatusItemWithLength, "statusItemWithLength:"}, {&selRetain, "retain"},
		{&selButton, "button"}, {&selSetTitle, "setTitle:"}, {&selSetToolTip, "setToolTip:"}, {&selSetImage, "setImage:"},
		{&selSetImagePosition, "setImagePosition:"}, {&selSetTarget, "setTarget:"}, {&selSetAction, "setAction:"}, {&selSetVisible, "setVisible:"},
		{&selSymbolImage, "imageWithSystemSymbolName:accessibilityDescription:"}, {&selSetTemplate, "setTemplate:"},
		{&selStringWithUTF8, "stringWithUTF8String:"},
		{&selPerformOnMain, "performSelectorOnMainThread:withObject:waitUntilDone:"},
		{&selClicked, "sentinelgoClicked:"}, {&selRefresh, "sentinelgoRefresh:"},
	} {
		*s.sel = objc.RegisterName(s.name)
	}

	t := &macTray{open: open}
	theMacTray = t
	cls, err := objc.RegisterClass("SentinelGoConsentTrayTarget", objc.GetClass("NSObject"), nil, nil, []objc.MethodDef{
		{Cmd: selClicked, Fn: func(_ objc.ID, _ objc.SEL, _ objc.ID) { theMacTray.open() }},
		{Cmd: selRefresh, Fn: func(_ objc.ID, _ objc.SEL, _ objc.ID) { theMacTray.refresh() }},
	})
	if err != nil {
		return fmt.Errorf("register the click target: %w", err)
	}
	target := objc.ID(cls).Send(selNew)

	pool := objc.ID(objc.GetClass("NSAutoreleasePool")).Send(selAlloc).Send(selInit)
	app := objc.ID(objc.GetClass("NSApplication")).Send(selSharedApplication)
	app.Send(selSetActivationPolicy, nsApplicationActivationPolicyAccessory)
	bar := objc.ID(objc.GetClass("NSStatusBar")).Send(selSystemStatusBar)
	t.item = bar.Send(selStatusItemWithLength, float64(nsVariableStatusItemLength)).Send(selRetain)
	t.button = t.item.Send(selButton)
	if t.item == 0 || t.button == 0 {
		pool.Send(selRelease)
		return fmt.Errorf("no status item")
	}
	// SF Symbols exist from macOS 11; older systems show the count alone.
	if img := objc.ID(objc.GetClass("NSImage")).Send(selSymbolImage, nsString("exclamationmark.shield.fill"), nsString("IT request")); img != 0 {
		img.Send(selSetTemplate, true)
		t.button.Send(selSetImage, img)
		t.button.Send(selSetImagePosition, nsImageLeft)
	}
	t.button.Send(selSetTarget, target)
	t.button.Send(selSetAction, selClicked)
	t.item.Send(selSetVisible, false)
	pool.Send(selRelease)

	go func() {
		for s := range states {
			t.mu.Lock()
			t.pending = &s
			t.mu.Unlock()
			target.Send(selPerformOnMain, selRefresh, objc.ID(0), false)
		}
		// The helper closed the pipe: the menu bar item goes with the
		// process.
		os.Exit(0)
	}()
	app.Send(selRun) // returns only if the app is stopped
	return nil
}

// refresh shows the newest state; on the main thread.
func (t *macTray) refresh() {
	t.mu.Lock()
	s := t.pending
	t.pending = nil
	t.mu.Unlock()
	if s == nil {
		return
	}
	if s.Count == 0 {
		t.item.Send(selSetVisible, false)
		return
	}
	t.button.Send(selSetTitle, nsString(" "+BadgeText(s.Count)))
	t.button.Send(selSetToolTip, nsString(s.Tooltip))
	t.item.Send(selSetVisible, true)
}

// nsString is an autoreleased NSString.
func nsString(s string) objc.ID {
	return objc.ID(objc.GetClass("NSString")).Send(selStringWithUTF8, s)
}
