//go:build windows

package dialog

import (
	"context"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"sentinelgo/internal/binpath"
)

// available: Windows always has the dialog (Windows PowerShell).
func available() bool { return true }

// formProcAttr starts the PowerShell that shows the form without a console
// window (CREATE_NO_WINDOW). It must not set HideWindow: that passes SW_HIDE
// in STARTUPINFO, which Windows applies to the process's first window, and
// with no console that is the form itself, so the dialog would wait,
// invisible, until it times out (#593).
func formProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
}

// winScript shows the request with View script, Allow and Deny, and prints
// the choice. The title, message and variables come from environment
// variables, the script from stdin.
const winScript = `$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
$script = [Console]::In.ReadToEnd()
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$nl = [Environment]::NewLine
$f = New-Object System.Windows.Forms.Form
$f.Text = $env:SG_TITLE
$f.TopMost = $true
$f.StartPosition = 'CenterScreen'
$f.FormBorderStyle = 'FixedDialog'
$f.MaximizeBox = $false
$f.MinimizeBox = $false
$f.ClientSize = New-Object System.Drawing.Size(540, 280)
$f.Tag = 'dismiss'
$l = New-Object System.Windows.Forms.Label
$l.Text = ($env:SG_MSG -replace "\r?\n", $nl)
$l.SetBounds(12, 12, 516, 210)
$f.Controls.Add($l)
function Show-Script {
  $v = New-Object System.Windows.Forms.Form
  $v.Text = $env:SG_TITLE + ' - script'
  $v.StartPosition = 'CenterParent'
  $v.ClientSize = New-Object System.Drawing.Size(820, 560)
  $t = New-Object System.Windows.Forms.TextBox
  $t.Multiline = $true
  $t.ReadOnly = $true
  $t.WordWrap = $false
  $t.ScrollBars = 'Both'
  $t.Font = New-Object System.Drawing.Font('Consolas', 9)
  $t.Dock = 'Fill'
  $t.MaxLength = 0
  $t.Text = ($script -replace "\r?\n", $nl) + $nl + $nl + '--- Variables ---' + $nl + ($env:SG_VARS -replace "\r?\n", $nl)
  $v.Controls.Add($t)
  [void]$v.ShowDialog($f)
}
$view = New-Object System.Windows.Forms.Button
$view.Text = 'View script'
$view.SetBounds(12, 236, 120, 32)
$view.Add_Click({ Show-Script })
$f.Controls.Add($view)
$x = 284
foreach ($c in @(@('Allow', 'allow'), @('Deny', 'deny'))) {
  $b = New-Object System.Windows.Forms.Button
  $b.Text = $c[0]
  $b.Tag = $c[1]
  $b.SetBounds($x, 236, 120, 32)
  $b.Add_Click({ param($s, $e) $f.Tag = $s.Tag; $f.Close() })
  $f.Controls.Add($b)
  $x += 128
}
[void]$f.ShowDialog()
Write-Output $f.Tag`

// Show asks the owner with a WinForms dialog in the helper's (the user's)
// session and returns ChoiceAllow, ChoiceDeny or ChoiceDismiss.
func Show(ctx context.Context, a Ask) (string, error) {
	ps, ok := binpath.Lookup("powershell")
	if !ok {
		return "", ErrUnavailable
	}
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-Command", winScript) // #nosec G204 -- fixed script; text arrives via environment and stdin
	cmd.Env = append(cmd.Environ(), "SG_TITLE="+clip(a.Title), "SG_MSG="+clip(a.Message), "SG_VARS="+clip(a.Variables))
	cmd.Stdin = strings.NewReader(a.Script)
	cmd.SysProcAttr = formProcAttr()
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return ChoiceDismiss, nil // timed out: ask again later
		}
		return "", err
	}
	return parseChoice(string(out)), nil
}
