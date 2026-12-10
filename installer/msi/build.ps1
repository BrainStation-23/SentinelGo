<#
.SYNOPSIS
  Builds the generic SentinelGo MSI (#358) and checks the built package.

.DESCRIPTION
  Run from the repository root on Windows, with Go and WiX 4 (`wix`, with
  WixToolset.Util.wixext and WixToolset.UI.wixext added) available:

    pwsh installer/msi/build.ps1 -Tag v4.1.0 -AgentExe dist/sentinelgo-windows-amd64.exe -Out dist/sentinelgo-windows-amd64.msi
    pwsh installer/msi/build.ps1 -Tag v4.1.0 -Flavor readonly -AgentExe dist/sentinelgo-readonly-windows-amd64.exe -Out dist/sentinelgo-readonly-windows-amd64.msi

  CI builds both on every pull request; release.yml builds the released ones.
  The exe must be the -Flavor build: its `-version` says which it is. The
  other checks read the built MSI's tables, so they hold for what ships, not
  for what the .wxs was meant to produce:
    - ProductCode, UpgradeCode, ProductVersion and ProductName are
      scripts/msi's for the flavor;
    - the enrollment properties are hidden from logs and secure;
    - Installed apps offers no Uninstall (ARPNOREMOVE);
    - enrollment runs deferred, elevated, without logging its command line,
      after InstallFiles and before StartServices; self-service enrollment
      from the package's tag or file name (#612) runs the same way, only
      without ENROLLMENT_TOKEN or a typed code; a code typed into the
      dialog (#613) runs the same way, without ENROLLMENT_TOKEN;
    - the code dialog (#613) is shown only in a full-UI first install with
      no ENROLLMENT_TOKEN, code, policy key or console-named file;
    - the uninstall check (#566) runs the same way, right after
      InstallInitialize and before StopServices, only on a full removal
      that isn't a major upgrade;
    - CONSENT_MODE (#581) is secure, and SetConsentMode runs deferred and
      elevated after InstallFiles and before StartServices.
#>
param(
  [Parameter(Mandatory)] [string] $Tag,
  [Parameter(Mandatory)] [string] $AgentExe,
  [Parameter(Mandatory)] [string] $Out,
  [ValidateSet("full", "readonly")] [string] $Flavor = "full",
  [string] $Wix = "wix",
  [string] $Source = "installer/msi/sentinelgo.wxs"
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# The exe must be the build the MSI is named for.
$exeVersion = & (Resolve-Path $AgentExe).Path -version
if ($LASTEXITCODE -ne 0) { throw "$AgentExe -version failed" }
if (-not ($exeVersion -contains "Build flavor: $Flavor")) {
  throw "$AgentExe is not the $Flavor build:`n$($exeVersion -join "`n")"
}

$vars = @{}
foreach ($line in (go run ./scripts/msi -version $Tag -flavor $Flavor -vars)) {
  if ($LASTEXITCODE -ne 0) { throw "scripts/msi failed" }
  $k, $v = $line -split "=", 2
  $vars[$k] = $v
}
if ($LASTEXITCODE -ne 0) { throw "scripts/msi failed" }

& $Wix build $Source -arch x64 -ext WixToolset.Util.wixext -ext WixToolset.UI.wixext `
  -d "Version=$($vars.MSI_VERSION)" -d "ProductCode=$($vars.PRODUCT_CODE)" -d "UpgradeCode=$($vars.UPGRADE_CODE)" `
  -d "ProductName=$($vars.PRODUCT_NAME)" -d "AgentExe=$AgentExe" -o $Out
if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
Remove-Item -ErrorAction SilentlyContinue ([IO.Path]::ChangeExtension($Out, ".wixpdb"))

# Read the built MSI through the Windows Installer automation interface.
$installer = New-Object -ComObject WindowsInstaller.Installer
function Invoke-Com($obj, [string] $name, [string] $kind, [object[]] $argv) {
  $obj.GetType().InvokeMember($name, $kind, $null, $obj, $argv)
}
$db = Invoke-Com $installer "OpenDatabase" "InvokeMethod" @((Resolve-Path $Out).Path, 0)
function Get-Rows([string] $sql, [int] $columns) {
  $view = Invoke-Com $db "OpenView" "InvokeMethod" @($sql)
  [void](Invoke-Com $view "Execute" "InvokeMethod" @())
  $rows = @()
  while ($null -ne ($rec = Invoke-Com $view "Fetch" "InvokeMethod" @())) {
    $rows += , @(1..$columns | ForEach-Object { Invoke-Com $rec "StringData" "GetProperty" @([int] $_) })
  }
  [void](Invoke-Com $view "Close" "InvokeMethod" @())
  , $rows
}
function Get-Prop([string] $name) {
  $r = Get-Rows "SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = '$name'" 1
  if ($r.Count -eq 1) { $r[0][0] } else { "" }
}

$failed = @()
foreach ($p in @(@("ProductCode", $vars.PRODUCT_CODE), @("UpgradeCode", $vars.UPGRADE_CODE), @("ProductVersion", $vars.MSI_VERSION), @("ProductName", $vars.PRODUCT_NAME))) {
  $got = Get-Prop $p[0]
  if ($got -ne $p[1]) { $failed += "$($p[0]) is '$got', want '$($p[1])'" }
}
if ((Get-Prop "ARPNOREMOVE") -ne "1") { $failed += "ARPNOREMOVE isn't set: Installed apps would offer Uninstall" }
$hidden = (Get-Prop "MsiHiddenProperties") -split ";"
$secure = (Get-Prop "SecureCustomProperties") -split ";"
foreach ($p in "SERVER_URL", "ANON_KEY", "ENROLLMENT_TOKEN", "ENROLLMENT_CODE", "UNINSTALL_TOKEN") {
  if ($hidden -notcontains $p) { $failed += "$p isn't in MsiHiddenProperties" }
  if ($secure -notcontains $p) { $failed += "$p isn't in SecureCustomProperties" }
}
if ($secure -notcontains "ENROLLMENT_CONSOLE") { $failed += "ENROLLMENT_CONSOLE isn't in SecureCustomProperties" }
if ($hidden -notcontains "POLICY_TOKEN") { $failed += "POLICY_TOKEN isn't in MsiHiddenProperties" }
foreach ($p in "EnrollAgent", "EnrollFromInstaller", "EnrollFromCode", "UninstallCheck") {
  if ($hidden -notcontains $p) { $failed += "the command line of $p isn't hidden" }
  $ca = Get-Rows "SELECT ``Type``, ``Target`` FROM ``CustomAction`` WHERE ``Action`` = '$p'" 2
  # 0x400 deferred, 0x800 no impersonation (SYSTEM), 0x2000 HideTarget.
  if ($ca.Count -ne 1 -or $ca[0][1] -ne "WixSilentExec64" -or (([int] $ca[0][0]) -band 0x2C00) -ne 0x2C00) {
    $failed += "$p must be a deferred, no-impersonate, HideTarget WixSilentExec64 action: $($ca | ForEach-Object { $_ -join ' ' })"
  }
}
# The other build's MSI of the same version (same UpgradeCode, another
# ProductCode) must be removed, not installed beside this one: the upgrade
# row's VersionMax is this version, inclusive (msidbUpgradeAttributesVersionMaxInclusive 0x200).
$up = Get-Rows "SELECT ``Attributes``, ``VersionMax`` FROM ``Upgrade`` WHERE ``ActionProperty`` = 'WIX_UPGRADE_DETECTED'" 2
if ($up.Count -ne 1 -or $up[0][1] -ne $vars.MSI_VERSION -or (([int] $up[0][0]) -band 0x200) -ne 0x200) {
  $failed += "the major upgrade must include this version (AllowSameVersionUpgrades): $($up | ForEach-Object { $_ -join ' ' })"
}
$seq = @{}
$cond = @{}
foreach ($r in (Get-Rows "SELECT ``Action``, ``Sequence``, ``Condition`` FROM ``InstallExecuteSequence``" 3)) { $seq[$r[0]] = [int] $r[1]; $cond[$r[0]] = $r[2] }
# Removing the old product inside the transaction lets a failed install roll
# it back, instead of leaving the device with no agent.
if (-not ($seq.ContainsKey("RemoveExistingProducts") -and $seq.InstallInitialize -lt $seq.RemoveExistingProducts -and $seq.RemoveExistingProducts -lt $seq.InstallFiles)) {
  $failed += "RemoveExistingProducts must run after InstallInitialize and before InstallFiles"
}
foreach ($p in "EnrollAgent", "EnrollFromInstaller", "EnrollFromCode") {
  if (-not ($seq.ContainsKey($p) -and $seq.InstallFiles -lt $seq[$p] -and $seq[$p] -lt $seq.StartServices)) {
    $failed += "$p must run after InstallFiles and before StartServices"
  }
}
# Self-service enrollment (#612) runs only when no token was passed, so MSI
# properties always win over the package's tag or file name; a typed code
# (#613) replaces the tag, and a policy key's token (#613) wins over it.
if ($cond.EnrollFromInstaller -ne 'NOT ENROLLMENT_TOKEN AND NOT ENROLLMENT_CODE AND NOT POLICY_TOKEN AND NOT REMOVE') {
  $failed += "EnrollFromInstaller's condition is '$($cond.EnrollFromInstaller)', want 'NOT ENROLLMENT_TOKEN AND NOT ENROLLMENT_CODE AND NOT POLICY_TOKEN AND NOT REMOVE'"
}
if ($cond.EnrollFromCode -ne 'ENROLLMENT_CODE AND NOT ENROLLMENT_TOKEN AND NOT REMOVE') {
  $failed += "EnrollFromCode's condition is '$($cond.EnrollFromCode)', want 'ENROLLMENT_CODE AND NOT ENROLLMENT_TOKEN AND NOT REMOVE'"
}
# The code dialog (#613) asks only where nothing else enrolls the agent, and
# never in a silent install (UILevel 5 is full UI).
$ui = @{}
foreach ($r in (Get-Rows "SELECT ``Action``, ``Sequence``, ``Condition`` FROM ``InstallUISequence``" 3)) { $ui[$r[0]] = @([int] $r[1], $r[2]) }
if (-not ($ui.ContainsKey("EnrollCodeDlg") -and $ui.ContainsKey("ProgressDlg") -and $ui.EnrollCodeDlg[0] -lt $ui.ProgressDlg[0])) {
  $failed += "EnrollCodeDlg must be shown before ProgressDlg"
} else {
  foreach ($term in "UILevel = 5", "NOT Installed", "NOT WIX_UPGRADE_DETECTED", "NOT ENROLLMENT_TOKEN", "NOT ENROLLMENT_CODE", "NOT POLICY_TOKEN", "NOT CONFIG_EXISTS", 'NOT (OriginalDatabase >< "\SentinelGo-"') {
    if (-not $ui.EnrollCodeDlg[1].Contains($term)) { $failed += "EnrollCodeDlg's condition lacks '$term': $($ui.EnrollCodeDlg[1])" }
  }
}
# A file named like a console download shows its name, with the console in
# it, before installing (#623 review): the name isn't covered by the
# signature. Same conditions as the code dialog, for the other kind of file.
# "\SentinelGo-" is matched with its case (><), as the agent matches the
# name: a case-insensitive match would take sentinelgo-windows-amd64.msi under
# any folder with a "_" for a console download (#623 review).
if (-not ($ui.ContainsKey("ConsoleDownloadDlg") -and $ui.ConsoleDownloadDlg[0] -lt $ui.ProgressDlg[0])) {
  $failed += "ConsoleDownloadDlg must be shown before ProgressDlg"
} else {
  foreach ($term in "UILevel = 5", "NOT Installed", "NOT WIX_UPGRADE_DETECTED", "NOT ENROLLMENT_TOKEN", "NOT ENROLLMENT_CODE", "NOT POLICY_TOKEN", "NOT CONFIG_EXISTS", 'AND OriginalDatabase >< "\SentinelGo-"') {
    if (-not $ui.ConsoleDownloadDlg[1].Contains($term)) { $failed += "ConsoleDownloadDlg's condition lacks '$term': $($ui.ConsoleDownloadDlg[1])" }
  }
}
$appSearch = foreach ($r in (Get-Rows "SELECT ``Property``, ``Signature_`` FROM ``AppSearch``" 2)) { $r[0] }
if ($appSearch -notcontains "CONFIG_EXISTS") { $failed += "CONFIG_EXISTS must be found by AppSearch (an earlier install's config.json)" }
# The data folder is under Program Files (#636), never C:\SentinelGo, which
# any user can create: the service and every custom action pass it.
$dirs = @{}
foreach ($r in (Get-Rows "SELECT ``Directory``, ``Directory_Parent``, ``DefaultDir`` FROM ``Directory``" 3)) { $dirs[$r[0]] = @($r[1], $r[2]) }
if (-not ($dirs.ContainsKey("CONFIGFOLDER") -and $dirs.CONFIGFOLDER[0] -eq "INSTALLFOLDER" -and $dirs.INSTALLFOLDER[0] -eq "ProgramFiles64Folder")) {
  $failed += "CONFIGFOLDER must be INSTALLFOLDER\.sentinelgo under ProgramFiles64Folder"
}
$svcArgs = Get-Rows "SELECT ``Arguments`` FROM ``ServiceInstall``" 1
if (-not ($svcArgs.Count -eq 1 -and $svcArgs[0][0] -eq '-config "[CONFIGFOLDER]config.json"')) { $failed += "the service must run with -config [CONFIGFOLDER]config.json: $svcArgs" }
$setDirs = Get-Rows "SELECT ``Action``, ``Target`` FROM ``CustomAction``" 2 | Where-Object { $_[1] -like '*C:\SentinelGo*' }
if ($setDirs) { $failed += "a custom action still uses C:\SentinelGo: $($setDirs | ForEach-Object { $_ -join ' ' })" }
$search = Get-Rows "SELECT ``Root``, ``Key``, ``Name``, ``Type`` FROM ``RegLocator`` WHERE ``Signature_`` = 'PolicyToken'" 4
if ($search.Count -ne 1 -or $search[0][1] -ne 'SOFTWARE\Policies\SentinelGo' -or $search[0][2] -ne 'EnrollmentToken') {
  $failed += "POLICY_TOKEN must search HKLM\SOFTWARE\Policies\SentinelGo EnrollmentToken: $($search | ForEach-Object { $_ -join ' ' })"
}
# The consent mode (#581) is set by the installed exe as SYSTEM, before the
# service first starts.
if ($secure -notcontains "CONSENT_MODE") { $failed += "CONSENT_MODE isn't in SecureCustomProperties" }
$ca = Get-Rows "SELECT ``Type``, ``Target`` FROM ``CustomAction`` WHERE ``Action`` = 'SetConsentMode'" 2
if ($ca.Count -ne 1 -or $ca[0][1] -ne "WixSilentExec64" -or (([int] $ca[0][0]) -band 0x0C00) -ne 0x0C00) {
  $failed += "SetConsentMode must be a deferred, no-impersonate WixSilentExec64 action: $($ca | ForEach-Object { $_ -join ' ' })"
}
if (-not ($seq.ContainsKey("SetConsentMode") -and $seq.InstallFiles -lt $seq.SetConsentMode -and $seq.SetConsentMode -lt $seq.StartServices)) {
  $failed += "SetConsentMode must run after InstallFiles and before StartServices"
}
# The uninstall check runs before anything is stopped or removed, and never
# on a major upgrade (UPGRADINGPRODUCTCODE), which must not need the token.
if (-not ($seq.ContainsKey("UninstallCheck") -and $seq.InstallInitialize -lt $seq.UninstallCheck -and $seq.UninstallCheck -lt $seq.StopServices -and $seq.UninstallCheck -lt $seq.RemoveFiles)) {
  $failed += "UninstallCheck must run after InstallInitialize and before StopServices and RemoveFiles"
}
if ($cond.UninstallCheck -ne 'REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE') {
  $failed += "UninstallCheck's condition is '$($cond.UninstallCheck)', want 'REMOVE~=`"ALL`" AND NOT UPGRADINGPRODUCTCODE'"
}

if ($failed.Count -gt 0) {
  $failed | ForEach-Object { Write-Host "::error::$Out`: $_" }
  exit 1
}
Write-Host "Built $Out ($Flavor build, version $($vars.MSI_VERSION), ProductCode $($vars.PRODUCT_CODE)); checks passed."
