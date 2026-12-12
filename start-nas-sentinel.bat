@echo off
setlocal EnableExtensions
cd /d "%~dp0"

echo ============================================================
echo   Starting NAS Sentinel Standalone Background Server...
echo   Dashboard URL: http://127.0.0.1:8088
echo   Novice path  : double-click THIS file (start-nas-sentinel.bat)
echo ============================================================

set "NS_PYTHONW="
set "NS_PYTHON="
set "NS_PORT=8088"
if defined MONITOR_PORT set "NS_PORT=%MONITOR_PORT%"
set "NS_DATA=%~dp0nas-sentinel\data"
rem NAS_SENTINEL_UNATTENDED=1: no browser, no pause (CI / automation).

rem Already running? Do not start a second instance that would fail to bind.
call :is_listening
if not errorlevel 1 (
    echo [OK] NAS Sentinel is already running on port %NS_PORT%.
    if not "%NAS_SENTINEL_UNATTENDED%"=="1" start "" http://127.0.0.1:%NS_PORT%
    exit /b 0
)

rem 1) Portable embed next to the repo (no system Python / PATH needed)
if exist "%~dp0runtime\python\pythonw.exe" set "NS_PYTHONW=%~dp0runtime\python\pythonw.exe"
if exist "%~dp0runtime\python\python.exe"  set "NS_PYTHON=%~dp0runtime\python\python.exe"

rem 2) PATH — skip Windows Store WindowsApps stubs (alias that is not a real Python)
if not defined NS_PYTHONW (
    for /f "delims=" %%P in ('where pythonw 2^>nul') do (
        echo %%P | findstr /i /c:"\WindowsApps\" >nul
        if errorlevel 1 if not defined NS_PYTHONW set "NS_PYTHONW=%%P"
    )
)
if not defined NS_PYTHON (
    for /f "delims=" %%P in ('where python 2^>nul') do (
        echo %%P | findstr /i /c:"\WindowsApps\" >nul
        if errorlevel 1 if not defined NS_PYTHON set "NS_PYTHON=%%P"
    )
)

rem 3) Per-user installs (no PATH checkbox), newest first: Python3XX and Python3XX-32
for /L %%V in (20,-1,8) do (
    for %%S in ("" "-32") do (
        if not defined NS_PYTHONW if exist "%LOCALAPPDATA%\Programs\Python\Python3%%V%%~S\pythonw.exe" set "NS_PYTHONW=%LOCALAPPDATA%\Programs\Python\Python3%%V%%~S\pythonw.exe"
        if not defined NS_PYTHON  if exist "%LOCALAPPDATA%\Programs\Python\Python3%%V%%~S\python.exe"  set "NS_PYTHON=%LOCALAPPDATA%\Programs\Python\Python3%%V%%~S\python.exe"
    )
)

rem 4) All-users installs: %ProgramFiles%, %ProgramFiles(x86)%, %SystemDrive%\Python3XX
for /L %%V in (20,-1,8) do (
    for %%S in ("" "-32") do (
        for %%B in ("%ProgramFiles%" "%ProgramFiles(x86)%" "%SystemDrive%") do (
            if not defined NS_PYTHONW if exist "%%~B\Python3%%V%%~S\pythonw.exe" set "NS_PYTHONW=%%~B\Python3%%V%%~S\pythonw.exe"
            if not defined NS_PYTHON  if exist "%%~B\Python3%%V%%~S\python.exe"  set "NS_PYTHON=%%~B\Python3%%V%%~S\python.exe"
        )
    )
)

rem Reject WindowsApps if it slipped in via AppData-style paths; smoke-test console python
rem NOTE: inside ( ) blocks always quote %NS_PYTHON%/%NS_PYTHONW%: a path such as
rem "C:\Program Files (x86)\..." would otherwise close the block early.
if defined NS_PYTHON (
    echo "%NS_PYTHON%" | findstr /i /c:"\WindowsApps\" >nul
    if not errorlevel 1 set "NS_PYTHON="
)
if defined NS_PYTHONW (
    echo "%NS_PYTHONW%" | findstr /i /c:"\WindowsApps\" >nul
    if not errorlevel 1 set "NS_PYTHONW="
)

rem Prefer smoke-testing a console interpreter before accepting PATH/AppData
if defined NS_PYTHON (
    echo "%NS_PYTHON%" | findstr /i /c:"\runtime\python\" >nul
    if errorlevel 1 (
        "%NS_PYTHON%" -c "import sys" >nul 2>&1
        if errorlevel 1 (
            echo [!] Ignoring non-working Python: "%NS_PYTHON%"
            set "NS_PYTHON="
            set "NS_PYTHONW="
        )
    )
)

if not defined NS_PYTHONW if defined NS_PYTHON set "NS_PYTHONW=%NS_PYTHON%"

if not defined NS_PYTHONW (
    echo [!] No usable Python found ^(Windows Store stubs ignored^).
    echo [!] Fetching official portable embed from python.org...
    echo     ^(SHA-256 pinned in scripts\ensure-portable-python.ps1 — see scripts\PORTABLE-WINDOWS.md^)
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\ensure-portable-python.ps1" -RepoRoot "%~dp0."
    if errorlevel 1 (
        echo ============================================================
        echo [!] Portable Python setup failed ^(hash mismatch / network / extract^).
        echo [!] Fix network / retry, OR install Python 3 from:
        echo [!]   https://www.python.org/downloads/
        echo [!] ^(Optional: check "Add Python to PATH"^)
        echo [!] Or pre-zip runtime\python\ for fully offline use.
        echo ============================================================
        if not "%NAS_SENTINEL_UNATTENDED%"=="1" pause
        exit /b 1
    )
    if exist "%~dp0runtime\python\pythonw.exe" set "NS_PYTHONW=%~dp0runtime\python\pythonw.exe"
    if exist "%~dp0runtime\python\python.exe"  set "NS_PYTHON=%~dp0runtime\python\python.exe"
    if not defined NS_PYTHONW if defined NS_PYTHON set "NS_PYTHONW=%NS_PYTHON%"
)

if not defined NS_PYTHONW (
    echo [!] Python still not available after portable setup.
    if not "%NAS_SENTINEL_UNATTENDED%"=="1" pause
    exit /b 1
)

rem Hand the resolved interpreter to the VBS launcher. The env var covers direct
rem launches; the hint file covers the "NAS-Sentinel" scheduled task, which runs
rem in its own environment and does NOT inherit variables from this window (#15).
set "NAS_SENTINEL_PYTHONW=%NS_PYTHONW%"
if not exist "%NS_DATA%" mkdir "%NS_DATA%" >nul 2>&1
rem Written by Python as UTF-16LE: `echo` would use the console code page and
rem garble non-ASCII paths (e.g. C:\Users\<Chinese name>\...).
"%NS_PYTHONW%" -c "import pathlib,sys; pathlib.Path(sys.argv[1]).write_text(sys.argv[2], encoding='utf-16-le')" "%NS_DATA%\launcher_python.txt" "%NS_PYTHONW%" >nul 2>&1

schtasks /run /tn "NAS-Sentinel" >nul 2>&1
if errorlevel 1 (
    start "" wscript.exe "%~dp0start-nas-sentinel-background.vbs"
)

rem Do not claim success until the server is actually listening (up to ~20 s).
echo Waiting for the local server on port %NS_PORT% ...
for /L %%I in (1,1,20) do (
    call :is_listening
    if not errorlevel 1 goto :started
    ping 127.0.0.1 -n 2 >nul
)

echo ============================================================
echo [!] The server did not start listening on port %NS_PORT% within 20 seconds.
echo [!] Python tried : %NS_PYTHONW%
if exist "%NS_DATA%\launcher.log" (
    echo [!] Last lines of nas-sentinel\data\launcher.log:
    powershell -NoProfile -Command "Get-Content -LiteralPath '%NS_DATA%\launcher.log' -Tail 5" 2>nul
)
echo [!] To see the error, run in this folder:
echo [!]     "%NS_PYTHON%" nas-sentinel\server.py
echo [!] Common causes: port %NS_PORT% used by another program, or a broken Python install.
echo ============================================================
if not "%NAS_SENTINEL_UNATTENDED%"=="1" pause
exit /b 1

:started
echo [OK] Local server is listening on http://127.0.0.1:%NS_PORT%
echo - Python           : %NS_PYTHONW%
echo - Opening Web Wizard: http://127.0.0.1:%NS_PORT%
echo - Unlock            : browser on this PC auto-loads the API token
echo                       ^(loopback only — no need to open api_token.txt^)
echo - Backup token file : nas-sentinel\data\api_token.txt  ^(or API_TOKEN env^)
echo - APIs              : still require Authorization: Bearer ^<token^>
echo - Stop Service      : stop-nas-sentinel.bat
echo - Windows Autostart : install-autostart-service.bat
echo - Launcher log      : nas-sentinel\data\launcher.log
echo - Portable docs     : scripts\PORTABLE-WINDOWS.md
echo ============================================================

if not "%NAS_SENTINEL_UNATTENDED%"=="1" start "" http://127.0.0.1:%NS_PORT%
exit /b 0

rem ---------------------------------------------------------------------------
rem errorlevel 0 if something is LISTENING on %NS_PORT%, 1 otherwise.
:is_listening
netstat -ano -p tcp | findstr /r /c:":%NS_PORT% .*LISTENING" >nul 2>&1
if errorlevel 1 (
    netstat -ano -p tcpv6 | findstr /r /c:":%NS_PORT% .*LISTENING" >nul 2>&1
)
exit /b %errorlevel%
