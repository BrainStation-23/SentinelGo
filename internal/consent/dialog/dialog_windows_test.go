//go:build windows

package dialog

import (
	"testing"

	"golang.org/x/sys/windows"
)

// The form's PowerShell must start without a console but must not be
// started hidden: SW_HIDE would apply to the form itself (#593).
func TestFormProcAttr_FormStaysVisible(t *testing.T) {
	a := formProcAttr()
	if a.HideWindow {
		t.Error("HideWindow is set: Windows would hide the form, the first window the process shows")
	}
	if a.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Errorf("CreationFlags = %#x, want CREATE_NO_WINDOW so no console flashes up", a.CreationFlags)
	}
}
