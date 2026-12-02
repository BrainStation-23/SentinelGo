//go:build windows

package dialog

import (
	"context"
	"os/exec"
	"strings"
	"sync"

	"sentinelgo/internal/binpath"
)

// viewerScript shows a request's script read-only (#595): file name, facts
// and variables on top, the code below with line numbers and, for
// PowerShell, colours from PowerShell's own tokenizer. Text comes from
// environment variables and the script from stdin, never inside this
// script. It is a separate process so the Task Dialog stays as Windows
// draws it; it closes with the dialog.
const viewerScript = `$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
$script = [Console]::In.ReadToEnd()
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$ui = New-Object System.Drawing.Font('Segoe UI', 9.75)
$uiBold = New-Object System.Drawing.Font('Segoe UI Semibold', 9.75)
$uiHead = New-Object System.Drawing.Font('Segoe UI Semibold', 11.5)
$mono = New-Object System.Drawing.Font('Cascadia Mono', 10)
if ($mono.Name -ne 'Cascadia Mono') { $mono = New-Object System.Drawing.Font('Consolas', 10) }
$text = [System.Drawing.Color]::FromArgb(26, 26, 26)
$muted = [System.Drawing.Color]::FromArgb(96, 96, 96)

function New-Label($t, $font, $color) {
  $l = New-Object System.Windows.Forms.Label
  $l.Text = $t; $l.Font = $font; $l.ForeColor = $color; $l.AutoSize = $true
  $l.UseMnemonic = $false
  return $l
}

function Get-CharColors([string]$code) {
  $colors = New-Object byte[] ($code.Length)
  for ($i = 0; $i -lt $colors.Length; $i++) { $colors[$i] = 1 }
  $errs = $null
  $tokens = [System.Management.Automation.PSParser]::Tokenize($code, [ref]$errs)
  foreach ($tk in $tokens) {
    $c = switch ([string]$tk.Type) {
      'Comment' { 2 } 'Keyword' { 3 } 'String' { 4 } 'Variable' { 5 } 'Member' { 5 }
      'Command' { 6 } 'CommandParameter' { 7 } 'Type' { 8 } 'Attribute' { 8 } 'Number' { 9 }
      default { 0 }
    }
    if ($c -eq 0) { continue }
    $end = [Math]::Min($tk.Start + $tk.Length, $colors.Length)
    for ($i = $tk.Start; $i -lt $end; $i++) { $colors[$i] = $c }
  }
  return ,$colors
}

# The script as RTF: grey line numbers, then the code, coloured when asked.
function ConvertTo-CodeRtf([string]$code, [bool]$highlight) {
  $code = $code -replace "` + "`" + `r` + "`" + `n", "` + "`" + `n"
  $colors = $null
  if ($highlight) { try { $colors = Get-CharColors $code } catch { $colors = $null } }
  $lines = $code.Split([char]10)
  $w = ([string]$lines.Count).Length
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append('{\rtf1\ansi\deff0{\fonttbl{\f0\fmodern ' + $mono.Name + ';}}')
  [void]$sb.Append('{\colortbl ;\red31\green31\blue31;\red0\green128\blue0;\red175\green0\blue219;\red163\green21\blue21;\red0\green16\blue128;\red121\green94\blue38;\red4\green81\blue165;\red38\green127\blue153;\red9\green134\blue88;\red160\green160\blue160;}')
  [void]$sb.Append('\f0\fs20 ')
  $pos = 0; $n = 0
  foreach ($line in $lines) {
    $n++
    [void]$sb.Append('\cf10 ' + ([string]$n).PadLeft($w) + '   ')
    $cur = -1
    for ($i = 0; $i -lt $line.Length; $i++) {
      $col = 1
      if ($colors) { $col = $colors[$pos + $i] }
      if ($col -ne $cur) { [void]$sb.Append('\cf' + $col + ' '); $cur = $col }
      $ch = $line[$i]
      $v = [int]$ch
      if ($ch -eq [char]'\') { [void]$sb.Append('\\') }
      elseif ($ch -eq [char]'{') { [void]$sb.Append('\{') }
      elseif ($ch -eq [char]'}') { [void]$sb.Append('\}') }
      elseif ($v -eq 9) { [void]$sb.Append('    ') }
      elseif ($v -lt 32) { }
      elseif ($v -gt 127) { [void]$sb.Append('\u' + [BitConverter]::ToInt16([BitConverter]::GetBytes([uint16]$v), 0) + '?') }
      else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('\par ')
    $pos += $line.Length + 1
  }
  [void]$sb.Append('}')
  return $sb.ToString()
}

$v = New-Object System.Windows.Forms.Form
$v.Text = $env:SG_TITLE
$v.Font = $ui
$v.StartPosition = 'CenterScreen'
$v.ClientSize = New-Object System.Drawing.Size(920, 640)
$v.MinimumSize = New-Object System.Drawing.Size(520, 360)
$v.MinimizeBox = $false
$v.ShowIcon = $false
$v.TopMost = $true
$v.BackColor = [System.Drawing.Color]::White

$head = New-Object System.Windows.Forms.FlowLayoutPanel
$head.FlowDirection = 'TopDown'; $head.WrapContents = $false
$head.AutoSize = $true; $head.Dock = 'Top'
$head.Padding = New-Object System.Windows.Forms.Padding(18, 14, 18, 12)
$head.Controls.Add((New-Label $env:SG_FILE $uiHead $text))
$facts = New-Label $env:SG_FACTS $ui $muted
$facts.Margin = New-Object System.Windows.Forms.Padding(0, 2, 0, 0)
$head.Controls.Add($facts)

$props = @()
try { $vp = $env:SG_VARS | ConvertFrom-Json; if ($vp -is [pscustomobject]) { $props = @($vp.PSObject.Properties) } } catch { }
if ($props.Count -gt 0) {
  $vt = New-Object System.Windows.Forms.TableLayoutPanel
  $vt.AutoSize = $true; $vt.ColumnCount = 2
  $vt.BackColor = [System.Drawing.Color]::FromArgb(246, 246, 246)
  $vt.Padding = New-Object System.Windows.Forms.Padding(10, 8, 14, 2)
  $vt.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
  [void]$vt.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('AutoSize')))
  [void]$vt.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('AutoSize')))
  $cap = New-Label 'Variables' $uiBold $text
  $cap.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 6)
  $vt.Controls.Add($cap, 0, 0); $vt.SetColumnSpan($cap, 2)
  $r = 1
  foreach ($p in $props) {
    $val = $p.Value
    if ($val -isnot [string]) { $val = $val | ConvertTo-Json -Compress -Depth 5 }
    $k = New-Label $p.Name $mono $muted; $k.Margin = New-Object System.Windows.Forms.Padding(0, 0, 24, 6)
    $vl = New-Label ([string]$val) $mono $text; $vl.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 6)
    $vl.MaximumSize = New-Object System.Drawing.Size(700, 0)
    $vt.Controls.Add($k, 0, $r); $vt.Controls.Add($vl, 1, $r); $r++
  }
  $head.Controls.Add($vt)
} elseif ($env:SG_VARS) {
  $raw = New-Label ('Variables: ' + $env:SG_VARS) $mono $muted
  $raw.MaximumSize = New-Object System.Drawing.Size(860, 120)
  $raw.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
  $head.Controls.Add($raw)
}

$sep = New-Object System.Windows.Forms.Panel
$sep.Dock = 'Top'; $sep.Height = 1; $sep.BackColor = [System.Drawing.Color]::FromArgb(229, 229, 229)

$t = New-Object System.Windows.Forms.RichTextBox
$t.ReadOnly = $true; $t.DetectUrls = $false; $t.WordWrap = $false
$t.ScrollBars = 'Both'; $t.BorderStyle = 'None'
$t.BackColor = [System.Drawing.Color]::White
$t.Dock = 'Fill'
$pad = New-Object System.Windows.Forms.Panel
$pad.Dock = 'Fill'; $pad.Padding = New-Object System.Windows.Forms.Padding(10, 8, 2, 2)
$pad.BackColor = [System.Drawing.Color]::White
$pad.Controls.Add($t)

$foot = New-Object System.Windows.Forms.Panel
$foot.Dock = 'Bottom'; $foot.Height = 56
$foot.BackColor = [System.Drawing.Color]::FromArgb(243, 243, 243)
$foot.Padding = New-Object System.Windows.Forms.Padding(0, 12, 20, 12)
$close = New-Object System.Windows.Forms.Button
$close.Text = 'Close'; $close.Width = 104; $close.Dock = 'Right'
$close.Add_Click({ $v.Close() })
$foot.Controls.Add($close)
$v.CancelButton = $close

# The control added last docks first.
$v.Controls.Add($pad); $v.Controls.Add($sep); $v.Controls.Add($head); $v.Controls.Add($foot)
$v.Add_Shown({
  # Load the text once the box is in the window: attaching it applies the
  # window's font, which resets a RichTextBox's fonts and colours.
  $t.Rtf = ConvertTo-CodeRtf $script ($env:SG_HL -eq '1')
  $t.SelectionStart = 0; $t.SelectionLength = 0
  $v.Activate(); $close.Focus()
})
[void]$v.ShowDialog()`

// viewer runs at most one script viewer for a dialog and closes it when the
// dialog ends.
type viewer struct {
	ctx context.Context
	a   Ask

	mu      sync.Mutex
	running bool
	wg      sync.WaitGroup
}

// open starts the viewer unless one is open already. It never blocks: the
// Task Dialog calls it from its window thread.
func (v *viewer) open() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.running || v.ctx.Err() != nil {
		return
	}
	ps, ok := binpath.Lookup("powershell")
	if !ok {
		return
	}
	title := "Script"
	file := "Script"
	if d := v.a.Details; d != nil {
		if d.Command != "" {
			title = "Script - " + d.Command
		}
		if d.ScriptName != "" {
			file = d.ScriptName
		}
	}
	facts, hl := viewerFacts(v.a)
	hlFlag := "0"
	if hl {
		hlFlag = "1"
	}
	cmd := exec.CommandContext(v.ctx, ps, "-NoProfile", "-NonInteractive", "-STA", "-ExecutionPolicy", "Bypass", "-Command", viewerScript) // #nosec G204 -- fixed script; text arrives via environment and stdin
	cmd.Env = append(cmd.Environ(), "SG_TITLE="+clip(title), "SG_FILE="+clip(file), "SG_FACTS="+clip(facts), "SG_VARS="+clip(v.a.Variables), "SG_HL="+hlFlag)
	cmd.Stdin = strings.NewReader(v.a.Script)
	cmd.SysProcAttr = formProcAttr()
	if err := cmd.Start(); err != nil {
		return
	}
	v.running = true
	v.wg.Add(1)
	go func() {
		defer v.wg.Done()
		_ = cmd.Wait()
		v.mu.Lock()
		v.running = false
		v.mu.Unlock()
	}()
}

// wait waits for the viewer to exit; its context closes it.
func (v *viewer) wait() { v.wg.Wait() }
