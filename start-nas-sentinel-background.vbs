' NAS Sentinel - hidden background launcher (used by start-nas-sentinel.bat and
' the "NAS-Sentinel" scheduled task created by install-autostart-service.bat).
'
' Task Scheduler starts this script in its own environment, so it must find
' Python on its own (issue #15). Resolution order:
'   1. %NAS_SENTINEL_PYTHONW%            (set by start-nas-sentinel.bat for direct launches)
'   2. nas-sentinel\data\launcher_python.txt (interpreter last resolved by start-nas-sentinel.bat)
'   3. runtime\python\                   (portable embeddable CPython)
'   4. PATH                              (pythonw.exe, then python.exe)
'   5. Per-user installs                 (%LOCALAPPDATA%\Programs\Python\Python3XX[-32])
'   6. All-users installs                (%ProgramFiles%, %ProgramFiles(x86)%, %SystemDrive%\Python3XX)
'   7. Python launcher                   (%SystemRoot%\pyw.exe)
' Windows Store "WindowsApps" aliases are always rejected.
'
' Every launch appends one line to nas-sentinel\data\launcher.log, so a failed
' autostart is never silent.
'
' Usage:
'   wscript start-nas-sentinel-background.vbs                 launch server hidden
'   cscript //nologo start-nas-sentinel-background.vbs /resolve-only
'                                                             print "source|path", exit 0/1 (tests)
Option Explicit

Const MIN_MINOR = 8
Const MAX_MINOR = 20
Const LOG_MAX_BYTES = 262144

Dim WshShell, fso, strRoot, strDataDir, strLogPath, resolveOnly
Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
strRoot = fso.GetParentFolderName(WScript.ScriptFullName)
strDataDir = strRoot & "\nas-sentinel\data"
strLogPath = strDataDir & "\launcher.log"

resolveOnly = False
If WScript.Arguments.Count > 0 Then
    If LCase(WScript.Arguments(0)) = "/resolve-only" Then resolveOnly = True
End If

Dim searched
searched = ""

Function ExpandEnv(name)
    Dim v
    v = WshShell.ExpandEnvironmentStrings("%" & name & "%")
    If v = "%" & name & "%" Then v = ""
    ExpandEnv = v
End Function

Function IsWindowsAppsStub(path)
    IsWindowsAppsStub = (InStr(1, LCase(path), "\windowsapps\", vbTextCompare) > 0)
End Function

' Returns True and records nothing if path is a usable interpreter.
Function Usable(path)
    Usable = False
    If path = "" Then Exit Function
    searched = searched & " " & path & ";"
    If IsWindowsAppsStub(path) Then Exit Function
    If fso.FileExists(path) Then Usable = True
End Function

Function FromEnvOverride()
    FromEnvOverride = ""
    Dim p
    p = Trim(ExpandEnv("NAS_SENTINEL_PYTHONW"))
    If Usable(p) Then FromEnvOverride = p
End Function

Function FromHintFile()
    FromHintFile = ""
    Dim hintPath, ts, p
    hintPath = strDataDir & "\launcher_python.txt"
    If Not fso.FileExists(hintPath) Then Exit Function
    On Error Resume Next
    Set ts = fso.OpenTextFile(hintPath, 1)
    If Err.Number = 0 Then
        If Not ts.AtEndOfStream Then p = Trim(ts.ReadLine)
        ts.Close
    End If
    On Error GoTo 0
    p = CleanHintLine(p)
    If Usable(p) Then FromHintFile = p
End Function

' Tolerate hand-edited hint files: UTF-8 BOM (read as ANSI or as U+FEFF),
' stray CR/LF (e.g. CR CR LF), tabs and surrounding quotes.
Function CleanHintLine(s)
    Dim t
    t = s
    If Left(t, 3) = Chr(239) & Chr(187) & Chr(191) Then t = Mid(t, 4)
    t = Replace(t, ChrW(&HFEFF), "")
    t = Replace(t, vbCr, "")
    t = Replace(t, vbLf, "")
    t = Replace(t, vbTab, " ")
    t = Trim(Replace(t, """", ""))
    CleanHintLine = t
End Function

Function FromPortable()
    FromPortable = ""
    If Usable(strRoot & "\runtime\python\pythonw.exe") Then
        FromPortable = strRoot & "\runtime\python\pythonw.exe"
    ElseIf Usable(strRoot & "\runtime\python\python.exe") Then
        FromPortable = strRoot & "\runtime\python\python.exe"
    End If
End Function

' Scan PATH directly (no `where`, which would flash a console window).
Function FromPath()
    FromPath = ""
    Dim dirs, exeNames, e, i, d
    dirs = Split(ExpandEnv("PATH"), ";")
    exeNames = Array("pythonw.exe", "python.exe")
    For Each e In exeNames
        For i = 0 To UBound(dirs)
            d = Trim(Replace(dirs(i), """", ""))
            If d <> "" Then
                If Right(d, 1) = "\" Then d = Left(d, Len(d) - 1)
                If Usable(d & "\" & e) Then
                    FromPath = d & "\" & e
                    Exit Function
                End If
            End If
        Next
    Next
End Function

' Look for Python3XX and Python3XX-32 under baseDir, newest first.
Function FromVersionedDirs(baseDir)
    FromVersionedDirs = ""
    If baseDir = "" Then Exit Function
    Dim minor, suffix, folder
    For minor = MAX_MINOR To MIN_MINOR Step -1
        For Each suffix In Array("", "-32")
            folder = baseDir & "\Python3" & minor & suffix
            If fso.FolderExists(folder) Then
                If Usable(folder & "\pythonw.exe") Then
                    FromVersionedDirs = folder & "\pythonw.exe"
                    Exit Function
                ElseIf Usable(folder & "\python.exe") Then
                    FromVersionedDirs = folder & "\python.exe"
                    Exit Function
                End If
            End If
        Next
    Next
End Function

Function FromUserInstalls()
    Dim base
    base = ExpandEnv("LOCALAPPDATA")
    If base = "" Then base = ExpandEnv("USERPROFILE") & "\AppData\Local"
    searched = searched & " " & base & "\Programs\Python\Python3*;"
    FromUserInstalls = FromVersionedDirs(base & "\Programs\Python")
End Function

Function FromAllUsersInstalls()
    FromAllUsersInstalls = ""
    Dim bases, b, p
    bases = Array(ExpandEnv("ProgramFiles"), ExpandEnv("ProgramFiles(x86)"), ExpandEnv("SystemDrive"))
    For Each b In bases
        If b <> "" Then
            searched = searched & " " & b & "\Python3*;"
            p = FromVersionedDirs(b)
            If p <> "" Then
                FromAllUsersInstalls = p
                Exit Function
            End If
        End If
    Next
End Function

Function FromPyLauncher()
    FromPyLauncher = ""
    Dim p
    p = ExpandEnv("SystemRoot") & "\pyw.exe"
    If ExpandEnv("SystemRoot") <> "" And Usable(p) Then FromPyLauncher = p
End Function

Sub WriteLog(message)
    On Error Resume Next
    If Not fso.FolderExists(strDataDir) Then fso.CreateFolder strDataDir
    If fso.FileExists(strLogPath) Then
        If fso.GetFile(strLogPath).Size > LOG_MAX_BYTES Then fso.DeleteFile strLogPath, True
    End If
    Dim ts
    Set ts = fso.OpenTextFile(strLogPath, 8, True)
    ts.WriteLine Year(Now) & "-" & Right("0" & Month(Now), 2) & "-" & Right("0" & Day(Now), 2) & " " & _
                 FormatDateTime(Now, vbLongTime) & " [vbs] " & message
    ts.Close
    On Error GoTo 0
End Sub

' ---- Resolve -------------------------------------------------------------
Dim strPythonw, strSource
strPythonw = FromEnvOverride():        strSource = "env"
If strPythonw = "" Then strPythonw = FromHintFile():        strSource = "hint"
If strPythonw = "" Then strPythonw = FromPortable():        strSource = "portable"
If strPythonw = "" Then strPythonw = FromPath():            strSource = "path"
If strPythonw = "" Then strPythonw = FromUserInstalls():    strSource = "user-install"
If strPythonw = "" Then strPythonw = FromAllUsersInstalls(): strSource = "all-users-install"
If strPythonw = "" Then strPythonw = FromPyLauncher():      strSource = "py-launcher"

If resolveOnly Then
    If strPythonw = "" Then
        WScript.StdOut.WriteLine "none|"
        WScript.Quit 1
    End If
    WScript.StdOut.WriteLine strSource & "|" & strPythonw
    WScript.Quit 0
End If

If strPythonw = "" Then
    WriteLog "ERROR no usable Python found (WindowsApps aliases ignored). Searched:" & searched & _
             " Fix: run start-nas-sentinel.bat once (it can fetch portable Python), or install Python 3.8+."
    WScript.Quit 1
End If

' ---- Launch --------------------------------------------------------------
Dim strServerPy, strCmd
strServerPy = strRoot & "\nas-sentinel\server.py"
If Not fso.FileExists(strServerPy) Then
    WriteLog "ERROR server.py not found at " & strServerPy
    WScript.Quit 1
End If

strCmd = """" & strPythonw & """ """ & strServerPy & """"
' Working directory = nas-sentinel so relative imports and data\ resolve.
WshShell.CurrentDirectory = strRoot & "\nas-sentinel"
WriteLog "launch python=" & strPythonw & " (source=" & strSource & ")"
' 0 = hidden window, False = do not wait.
WshShell.Run strCmd, 0, False
