@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "NS_PORT=8088"
if defined MONITOR_PORT set "NS_PORT=%MONITOR_PORT%"
echo ============================================================
echo   Stopping NAS Sentinel Server (Port %NS_PORT%)...
echo ============================================================

rem /t terminates the whole process tree: the server AND its ssh.exe children
rem (the inotify stream). Without /t those children are orphaned, keep their SSH
rem sessions open, and leave "python3 -u -" running on the NAS (issue #14).
rem The server also binds its children to a Job Object, so they die with it
rem even when it is killed some other way (Task Manager, crash).
set "NS_FOUND="
for /f "tokens=5" %%a in ('netstat -ano ^| findstr /r /c:":%NS_PORT% .*LISTENING"') do (
    if not "%%a"=="0" (
        set "NS_FOUND=1"
        echo Terminating PID %%a and its child processes ...
        taskkill /f /t /pid %%a >nul 2>&1
    )
)

if defined NS_FOUND (
    echo [OK] NAS Sentinel server stopped.
) else (
    echo [OK] NAS Sentinel was not running on port %NS_PORT%.
)
echo ============================================================
if not "%NAS_SENTINEL_UNATTENDED%"=="1" ping 127.0.0.1 -n 3 >nul
exit /b 0
