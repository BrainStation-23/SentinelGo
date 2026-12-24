@echo off
REM SentinelGo Windows Agent Installation Script
REM Enhanced version with better error handling and auto-start configuration
REM Usage: install.bat [install|uninstall|update|status|help|enable-autostart|disable-autostart] [--readonly] [--custodian]
REM 
REM To run as administrator:
REM   - Right-click install.bat and select "Run as administrator"
REM   - Or simply double-click (will auto-elevate if possible)

setlocal enabledelayedexpansion

REM Force working directory to script location (fixes Run as Administrator)
cd /d "%~dp0"

REM Configuration
set SERVICE_NAME=SentinelGo
set BINARY_NAME=sentinelgo.exe
REM Program Files, where only administrators can create anything (#636). It
REM used to be C:\SentinelGo, which any user can create before the install;
REM the agent moves LEGACY_DIR's data and removes it once it is healthy.
REM The 64-bit Program Files (the agent is amd64), also from a 32-bit cmd,
REM where %ProgramFiles% is "Program Files (x86)".
set "PROGRAM_FILES=%ProgramFiles%"
if defined ProgramW6432 set "PROGRAM_FILES=%ProgramW6432%"
set "INSTALL_DIR=%PROGRAM_FILES%\SentinelGo"
set CONFIG_DIR=%INSTALL_DIR%\.sentinelgo
set LEGACY_DIR=C:\SentinelGo
set REQUIRED_BINARY=sentinelgo-windows-amd64.exe

REM Arguments: the command (default install) and options, in any order.
REM --readonly installs the read-only build (#548): it reports inventory but
REM runs no scripts or device commands.
REM --custodian pins custodian consent mode (#581) for a device without an
REM interactive owner: its custodian approves commands in the portal.
set COMMAND=
set FLAVOR_ARG=
set CONSENT_ARG=
for %%A in (%*) do (
    if /i "%%~A"=="--readonly" (
        set FLAVOR_ARG=--readonly
    ) else if /i "%%~A"=="--custodian" (
        set CONSENT_ARG=--custodian
    ) else if not defined COMMAND (
        set "COMMAND=%%~A"
    )
)
if not defined COMMAND set COMMAND=install
if defined FLAVOR_ARG set REQUIRED_BINARY=sentinelgo-readonly-windows-amd64.exe
REM A download that carries only the read-only binary (the console's
REM read-only zip) installs it without --readonly: a double-click passes no
REM options. With both binaries next to the script the full one stays the
REM default. Setting FLAVOR_ARG also carries it into the elevated relaunch.
if not defined FLAVOR_ARG if not exist "%REQUIRED_BINARY%" if exist "sentinelgo-readonly-windows-amd64.exe" (
    set FLAVOR_ARG=--readonly
    set REQUIRED_BINARY=sentinelgo-readonly-windows-amd64.exe
)

REM Check administrator privileges and auto-elevate if needed
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [INFO] Administrator privileges required
    echo [INFO] Attempting to auto-elevate...
    
    REM Try to auto-elevate using VBScript (works from CMD)
    echo Set UAC = CreateObject^("Shell.Application"^) > "%temp%\getadmin.vbs"
    REM Relaunch with the same command and options (it used to always
    REM relaunch as "install").
    echo UAC.ShellExecute "%~f0", "!COMMAND! !FLAVOR_ARG! !CONSENT_ARG!", "", "runas", 1 >> "%temp%\getadmin.vbs"
    "%temp%\getadmin.vbs"
    del "%temp%\getadmin.vbs" >nul 2>&1
    exit /b 0
)

REM Command routing
if "%COMMAND%"=="install" goto install
if "%COMMAND%"=="uninstall" goto uninstall
if "%COMMAND%"=="update" goto update
if "%COMMAND%"=="status" goto status
if "%COMMAND%"=="help" goto help
if "%COMMAND%"=="enable-autostart" goto enable-autostart
if "%COMMAND%"=="disable-autostart" goto disable-autostart
goto unknown

:install
echo ========================================
echo SentinelGo Windows Agent Installation
echo ========================================
echo.

REM Step 1: Locate Installation Artifacts
echo [STEP 1] Locating installation artifacts...
if not exist "%REQUIRED_BINARY%" (
    echo [ERROR] Required binary not found: %REQUIRED_BINARY%
    echo [INFO] Ensure %REQUIRED_BINARY% is in the same directory as install.bat
    echo [INFO] Download from: https://github.com/BrainStation-23/SentinelGo/releases
    pause
    exit /b 1
)
echo [SUCCESS] Found %REQUIRED_BINARY%
call :verify_binary
if errorlevel 1 (
    echo [ERROR] Refusing to install a binary that failed verification
    pause
    exit /b 1
)
echo.

REM Step 2: Remove the existing service (if present). The agent's data
REM folder stays: its sealed state (agent.state) keeps the device's
REM identity across the reinstall, and an older install's data in
REM %LEGACY_DIR%\.sentinelgo is moved by the agent itself.
echo [STEP 2] Checking for existing installation...
sc query "%SERVICE_NAME%" >nul 2>&1
if %errorLevel% equ 0 (
    echo [INFO] Existing installation detected - replacing it...

    echo [INFO] Stopping existing service...
    sc stop "%SERVICE_NAME%" >nul 2>&1
    timeout /t 3 /nobreak >nul

    echo [INFO] Deleting existing service...
    sc delete "%SERVICE_NAME%" >nul 2>&1
    timeout /t 2 /nobreak >nul

    echo [SUCCESS] Existing service removed
) else (
    echo [INFO] No existing installation found - clean install
)
REM An older install's binary and icon in %LEGACY_DIR%: the agent runs from
REM %INSTALL_DIR% now. Its data folder stays until the agent has moved it.
if exist "%LEGACY_DIR%\%BINARY_NAME%" (
    del /F /Q "%LEGACY_DIR%\%BINARY_NAME%" "%LEGACY_DIR%\%BINARY_NAME%.backup" "%LEGACY_DIR%\sentinelgo.png" >nul 2>&1
    echo [INFO] Removed the old binary from %LEGACY_DIR%; the agent moves its data to %CONFIG_DIR%
)
echo.

REM Step 3: Prepare Installation Directory
echo [STEP 3] Preparing installation directory...
if not exist "%INSTALL_DIR%" (
    mkdir "%INSTALL_DIR%"
    echo [SUCCESS] Created %INSTALL_DIR%
)
if not exist "%CONFIG_DIR%" (
    mkdir "%CONFIG_DIR%"
    echo [SUCCESS] Created %CONFIG_DIR%
)

REM Permissions, as the MSI sets them. %INSTALL_DIR% keeps what it inherits
REM from Program Files: users may run sentinelgo.exe (the per-user DLP
REM helpers are this binary) but not change it. The data folder is SYSTEM
REM and Administrators only, owned by Administrators.
echo [INFO] Hardening the data folder's permissions...
icacls "%CONFIG_DIR%" /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" /grant:r "BUILTIN\Administrators:(OI)(CI)F" >nul 2>&1
set ACL_ERR=%errorLevel%
icacls "%CONFIG_DIR%" /setowner "*S-1-5-32-544" >nul 2>&1
if %ACL_ERR% equ 0 (
    echo [SUCCESS] Data folder permissions hardened - only SYSTEM and Administrators can use %CONFIG_DIR%
) else (
    echo [WARNING] Failed to harden the data folder's permissions
    echo [INFO] Manually run: icacls "%CONFIG_DIR%" /inheritance:r /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" /grant:r "BUILTIN\Administrators:(OI)(CI)F"
)
echo.

REM Step 4: Deploy the bundled config.json, if there is one (#639). It is an
REM import: the agent merges it over its sealed state (its identity and
REM other settings stay) and deletes it once it is healthy. A console
REM download rotates the agent's secret, so the bundled file must win over
REM what the device has. Re-running the same file changes nothing: the agent
REM skips an import it has already merged.
REM The file always goes to %CONFIG_DIR%, which this script just made
REM admin-only, never to %LEGACY_DIR%\.sentinelgo: any user can create that
REM folder, and a secret copied into it could be read by them (#623
REM review). The agent imports the new folder's config.json before an old
REM one; an older install's config.json, with the secret the download
REM replaced, is deleted. The target is deleted first, so the new file is
REM created by this administrator and passes the agent's owner check.
echo [STEP 4] Deploying configuration file...
if exist "config.json" (
    set "CONFIG_TARGET=%CONFIG_DIR%\config.json"
    if exist "%LEGACY_DIR%\.sentinelgo\config.json" del /F /Q "%LEGACY_DIR%\.sentinelgo\config.json" >nul 2>&1
    del /F /Q "!CONFIG_TARGET!" >nul 2>&1
    copy "config.json" "!CONFIG_TARGET!" /Y >nul 2>&1
    if !errorLevel! equ 0 (
        echo [SUCCESS] Configuration deployed to !CONFIG_TARGET!; the agent imports it on start
    ) else (
        echo [ERROR] Failed to deploy configuration to !CONFIG_TARGET!
        pause
        exit /b 1
    )
) else if exist "%CONFIG_DIR%\agent.state" (
    echo [SUCCESS] Existing agent configuration kept ^(identity preserved^)
) else if exist "%LEGACY_DIR%\.sentinelgo\config.json" (
    echo [SUCCESS] Existing agent configuration kept ^(the agent moves it from %LEGACY_DIR%^)
) else (
    echo [INFO] No config.json next to install.bat: the agent waits for an enrollment token.
    echo [INFO] As administrator: "%INSTALL_DIR%\%BINARY_NAME%" enroll -token ^<token^> -console ^<console address^>
)
echo.

REM Step 5: Deploy Agent Binary
echo [STEP 5] Deploying agent binary...
copy "%REQUIRED_BINARY%" "%INSTALL_DIR%\%BINARY_NAME%" /Y >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Binary deployed and renamed to %BINARY_NAME%
) else (
    echo [ERROR] Failed to deploy binary
    pause
    exit /b 1
)

REM The binary takes Program Files' permissions (/reset), whatever an earlier
REM copy had: only administrators can change it, users can run it.
icacls "%INSTALL_DIR%\%BINARY_NAME%" /reset >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Binary permissions set
) else (
    echo [WARNING] Failed to reset the binary's permissions
)

REM Deploy notification icon so the SentinelGo brand appears in Windows
REM Action Center. The agent's AUMID IconUri points at this file.
if exist "sentinelgo.png" (
    copy "sentinelgo.png" "%INSTALL_DIR%\sentinelgo.png" /Y >nul 2>&1
    if !errorLevel! equ 0 (
        echo [SUCCESS] Notification icon deployed to %INSTALL_DIR%\sentinelgo.png
    ) else (
        echo [WARNING] Failed to deploy notification icon
    )
) else (
    echo [WARNING] sentinelgo.png not found next to install.bat - desktop notifications will show without a branded icon
    echo [INFO] Download sentinelgo.png from https://github.com/BrainStation-23/SentinelGo/releases and place it in %INSTALL_DIR%
)
echo.

REM Step 5b: An enrollment token next to install.bat (#639), as a console
REM download carries it instead of credentials: enrollment.json's JSON
REM (enrollment_token, and server_url and anon_key or console_url). The
REM agent saves it sealed and enrolls when its service starts; it is never
REM on a command line or on screen. The file is single-use, so it is deleted
REM once saved, or when the agent is already configured and doesn't need it.
if exist "enrollment.json" (
    echo [STEP 5b] Saving the enrollment token...
    "%INSTALL_DIR%\%BINARY_NAME%" enroll -from-file "%CD%\enrollment.json" -config "%CONFIG_DIR%\config.json"
    if !errorLevel! equ 0 (
        del /F /Q "enrollment.json" >nul 2>&1
        echo [SUCCESS] Enrollment token handled ^(see above^); enrollment.json next to install.bat was deleted
    ) else if exist "%CONFIG_DIR%\agent.state" (
        echo [WARNING] The enrollment token in enrollment.json could not be saved ^(see above^); the agent keeps its current enrollment
    ) else (
        echo [ERROR] The enrollment token in enrollment.json could not be saved ^(see above^); fix the file and run install.bat again
        pause
        exit /b 1
    )
    echo.
)

REM Step 6: Install New Service with Auto-Start and Recovery
echo [STEP 6] Installing Windows service with auto-start...
sc create "%SERVICE_NAME%" binPath= "\"%INSTALL_DIR%\%BINARY_NAME%\"" start= auto DisplayName= "SentinelGo Agent" >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Service created with auto-start enabled
) else (
    echo [ERROR] Failed to create service (error code: %errorLevel%)
    echo [INFO] Continuing with installation - you can create the service manually later
    echo [INFO] Manual service creation: sc create "%SERVICE_NAME%" binPath= "\"%INSTALL_DIR%\%BINARY_NAME%\"" start= auto DisplayName= "SentinelGo Agent"
)

echo [INFO] Configuring service recovery (restart on failure)...
sc failure "%SERVICE_NAME%" reset= 86400 actions= restart/5000/restart/10000/restart/30000 >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Service recovery configured (restart on failure)
) else (
    echo [WARNING] Failed to configure service recovery
)

echo [INFO] Setting service to restart on system reboot...
sc config "%SERVICE_NAME%" start= auto >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Auto-start on boot enabled
) else (
    echo [WARNING] Failed to enable auto-start
)

REM Custodian consent mode (#581), before the service first starts. Without
REM --custodian nothing is written, so a reinstall keeps the device's mode.
if defined CONSENT_ARG (
    "%INSTALL_DIR%\%BINARY_NAME%" -consent-mode custodian -config "%CONFIG_DIR%\config.json"
    if !errorLevel! equ 0 (
        echo [SUCCESS] Consent mode set to custodian
    ) else (
        echo [WARNING] Failed to set consent mode. As administrator, run: "%INSTALL_DIR%\%BINARY_NAME%" -consent-mode custodian
    )
)

echo [INFO] Forcefully starting service...
sc start "%SERVICE_NAME%" >nul 2>&1
timeout /t 3 /nobreak >nul

REM Verify service is running
sc query "%SERVICE_NAME%" | find "RUNNING" >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Service is running
) else (
    echo [WARNING] Service may not be running, attempting force start...
    sc start "%SERVICE_NAME%" >nul 2>&1
    timeout /t 2 /nobreak >nul
    sc query "%SERVICE_NAME%" | find "RUNNING" >nul 2>&1
    if %errorLevel% equ 0 (
        echo [SUCCESS] Service started successfully on retry
    ) else (
        echo [ERROR] Service failed to start
        echo [INFO] Check service status with: sc query %SERVICE_NAME%
        echo [INFO] Start manually with: sc start %SERVICE_NAME%
    )
)
echo.

REM Step 7: Runtime Update Check Info
echo [STEP 7] Runtime update configuration...
echo [INFO] Agent configured with auto-update capability
echo [INFO] Update endpoint: GitHub Releases API

REM The version, from the binary: the agent's settings are sealed in
REM agent.state, and config.json is gone once imported (#636).
set CURRENT_VERSION=
if exist "%INSTALL_DIR%\%BINARY_NAME%" (
    for /f "tokens=1,* delims=:" %%a in ('""%INSTALL_DIR%\%BINARY_NAME%" -version 2^>nul"') do (
        if "%%a"=="SentinelGo version" set "CURRENT_VERSION=%%b"
    )
)
if not defined CURRENT_VERSION set "CURRENT_VERSION= Unknown"
echo [INFO] Current version:%CURRENT_VERSION%
echo [INFO] Auto-update enabled
echo.

echo ========================================
echo Installation Complete!
echo ========================================
echo.
echo Service Name: %SERVICE_NAME%
echo Install Path: %INSTALL_DIR%
echo Agent State:  %CONFIG_DIR%\agent.state
echo.
echo Useful commands:
echo   install.bat status              - Check service status
echo   install.bat uninstall           - Remove service
echo   install.bat update              - Update to latest version
echo   install.bat enable-autostart    - Enable auto-start on boot
echo   install.bat disable-autostart   - Disable auto-start
echo.
echo The agent will automatically check for updates on startup.
echo.

REM Restart prompt
echo Your computer needs a restart to properly work this application.
echo.
set /p RESTART_CHOICE="Do you want to restart? (y/yes n/no): "
if /i "%RESTART_CHOICE%"=="y" goto restart_computer
if /i "%RESTART_CHOICE%"=="yes" goto restart_computer
echo Restart canceled. Please restart later to ensure proper operation.
echo.
goto end

:restart_computer
echo [INFO] Restarting computer in 10 seconds...
shutdown /r /f /t 10
goto end

:uninstall
echo ========================================
echo SentinelGo Uninstall
echo ========================================
echo.

echo [INFO] Stopping service...
sc stop "%SERVICE_NAME%" >nul 2>&1
timeout /t 2 /nobreak >nul

echo [INFO] Deleting service...
sc delete "%SERVICE_NAME%" >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Service removed
) else (
    echo [WARNING] Service not found or already removed
)

echo [INFO] Removing files...
for %%D in ("%INSTALL_DIR%" "%LEGACY_DIR%") do (
    if exist "%%~D" (
        rmdir /S /Q "%%~D" >nul 2>&1
        if exist "%%~D" (
            echo [WARNING] Failed to remove %%~D
            echo [INFO] You may need to manually delete: %%~D
        ) else (
            echo [SUCCESS] Removed %%~D
        )
    )
)

echo.
echo [SUCCESS] Uninstall complete!
goto end

:update
echo ========================================
echo SentinelGo Update
echo ========================================
echo.

REM Check if binary exists
if not exist "%REQUIRED_BINARY%" (
    echo [ERROR] Update binary not found: %REQUIRED_BINARY%
    echo [INFO] Download latest version from: https://github.com/BrainStation-23/SentinelGo/releases
    pause
    exit /b 1
)
call :verify_binary
if errorlevel 1 (
    echo [ERROR] Refusing to install a binary that failed verification
    pause
    exit /b 1
)

REM An install from before #636 runs from %LEGACY_DIR%: reinstall it into
REM %INSTALL_DIR%, which keeps its data, instead of updating it in place.
if exist "%LEGACY_DIR%\%BINARY_NAME%" (
    echo [INFO] This install is in %LEGACY_DIR%; moving it to %INSTALL_DIR%...
    goto install
)

echo [INFO] Stopping service...
sc stop "%SERVICE_NAME%" >nul 2>&1
timeout /t 3 /nobreak >nul

echo [INFO] Updating binary...
copy "%REQUIRED_BINARY%" "%INSTALL_DIR%\%BINARY_NAME%" /Y >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Binary updated
) else (
    echo [ERROR] Failed to update binary
    pause
    exit /b 1
)

REM Program Files' permissions after replacing the binary.
icacls "%INSTALL_DIR%\%BINARY_NAME%" /reset >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Binary permissions set
) else (
    echo [WARNING] Failed to reset the binary's permissions after update
)

echo [INFO] Starting service...
sc start "%SERVICE_NAME%" >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Service restarted
) else (
    echo [WARNING] Service start may have failed
)

echo.
echo [SUCCESS] Update complete!
goto end

:status
echo ========================================
echo SentinelGo Status
echo ========================================
echo.

echo [INFO] Service Status:
sc query "%SERVICE_NAME%"
echo.

echo [INFO] Service Configuration:
sc qc "%SERVICE_NAME%" | find "START_TYPE"
echo.

echo [INFO] Installation Details:
if exist "%INSTALL_DIR%\%BINARY_NAME%" (
    echo Binary: [INSTALLED] %INSTALL_DIR%\%BINARY_NAME%
) else (
    echo Binary: [MISSING] %INSTALL_DIR%\%BINARY_NAME%
)

if exist "%CONFIG_DIR%\agent.state" (
    echo State: [EXISTS] %CONFIG_DIR%\agent.state
) else (
    echo State: [MISSING] %CONFIG_DIR%\agent.state
)
echo.
goto end

:enable-autostart
echo ========================================
echo Enable Auto-Start
echo ========================================
echo.

echo [INFO] Enabling auto-start for SentinelGo service...
sc config "%SERVICE_NAME%" start= auto >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Service configured to start automatically on boot
    echo [INFO] The service will now start automatically when Windows starts
) else (
    echo [ERROR] Failed to enable auto-start (error code: %errorLevel%)
    echo [INFO] Verify service exists with: install.bat status
    pause
    exit /b 1
)
echo.
goto end

:disable-autostart
echo ========================================
echo Disable Auto-Start
echo ========================================
echo.

echo [INFO] Disabling auto-start for SentinelGo service...
sc config "%SERVICE_NAME%" start= demand >nul 2>&1
if %errorLevel% equ 0 (
    echo [SUCCESS] Service configured for manual start
    echo [INFO] The service will no longer start automatically on boot
    echo [INFO] Start manually with: sc start %SERVICE_NAME%
) else (
    echo [ERROR] Failed to disable auto-start (error code: %errorLevel%)
    echo [INFO] Verify service exists with: install.bat status
    pause
    exit /b 1
)
echo.
goto end

:help
echo ========================================
echo SentinelGo Installation Script Help
echo ========================================
echo.
echo Usage: install.bat [command] [--readonly] [--custodian]
echo.
echo Options:
echo   --readonly           Install or update to the read-only build
echo                        (sentinelgo-readonly-windows-amd64.exe): it reports
echo                        inventory but runs no scripts or device commands
echo   --custodian          For a device without an interactive owner (e.g. a
echo                        server): its custodian approves commands in the
echo                        portal instead of an owner on the device
echo.
echo Commands:
echo   install              Install SentinelGo service (default)
echo   uninstall            Remove SentinelGo service completely
echo   update               Update to new binary version
echo   status               Check service and installation status
echo   enable-autostart     Configure service to start on boot
echo   disable-autostart    Configure service for manual start
echo   help                 Show this help message
echo.
echo Installation Requirements:
echo   - Administrator privileges
echo   - sentinelgo-windows-amd64.exe (or sentinelgo-readonly-windows-amd64.exe
echo     with --readonly) in current directory; with only the read-only
echo     binary present, it is installed without --readonly
echo   - optional, next to install.bat: enrollment.json (a single-use
echo     enrollment token; saved sealed, then deleted) or config.json
echo     (imported once by the agent; the newest one wins)
echo.
echo Examples:
echo   install.bat                    # Install service
echo   install.bat install            # Install service (explicit)
echo   install.bat uninstall          # Remove completely
echo   install.bat status             # Check status
echo   install.bat update             # Update binary
echo   install.bat enable-autostart   # Start on boot
echo   install.bat disable-autostart  # Manual start only
echo.
echo Paths:
echo   Installation: %INSTALL_DIR%
echo   Agent state: %CONFIG_DIR%\agent.state (sealed; config.json is imported once)
echo   Service Name: %SERVICE_NAME%
echo.
echo Auto-Start Configuration:
echo   - enable-autostart: Service starts automatically on Windows boot
echo   - disable-autostart: Service must be started manually
echo   - Default on install: Manual start (use enable-autostart to change)
echo.
goto end

:unknown
echo [ERROR] Unknown command: %COMMAND%
echo [INFO] Run 'install.bat help' for usage information
pause
exit /b 1

:end
pause
exit /b

REM verify_binary checks %REQUIRED_BINARY% against the SHA256SUMS published
REM with the release before it is installed as Administrator. A missing
REM SHA256SUMS, a mismatch, or a binary that is not listed fails (errorlevel 1).
:verify_binary
if not exist "SHA256SUMS" (
    echo [ERROR] SHA256SUMS not found next to install.bat; refusing to install an unverified binary
    echo [INFO] Download SHA256SUMS from https://github.com/BrainStation-23/SentinelGo/releases and place it next to install.bat
    exit /b 1
)
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$f='%REQUIRED_BINARY%'; $a=(Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash.ToLower(); $e=$null; foreach ($l in Get-Content -LiteralPath 'SHA256SUMS') { $p = $l.Trim() -split '\s+', 2; if ($p.Count -eq 2 -and $p[1].TrimStart('*') -eq $f) { $e = $p[0].ToLower(); break } }; if (-not $e) { Write-Host ('[ERROR] ' + $f + ' is not listed in SHA256SUMS'); exit 1 }; if ($a -ne $e) { Write-Host ('[ERROR] Checksum mismatch for ' + $f); Write-Host ('  expected: ' + $e); Write-Host ('  actual:   ' + $a); Write-Host '[ERROR] The file is corrupted or has been tampered with. Download it again from the official release.'; exit 1 }; Write-Host ('[SUCCESS] Verified ' + $f + ' against SHA256SUMS'); exit 0"
exit /b %errorLevel%