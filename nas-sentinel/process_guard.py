"""
Child-process lifetime management for the NAS Sentinel local server.

Problem (issue #14): the server keeps a long-lived `ssh` child streaming
inotify events from the NAS. If the server is killed (taskkill /f, Task
Manager, crash, logoff), that `ssh` child is orphaned, keeps its SSH session
open, and the remote `python3 -u -` keeps running on the NAS. Repeated
restarts accumulate orphans on both sides.

Defences:
  * Windows: put the server process itself into a Job Object with
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. Every child created afterwards
    inherits the job, so when the server dies for any reason the kernel
    closes the last job handle and terminates all remaining children.
    Self-assignment (instead of per-child assignment) has no race between
    process creation and job assignment.
  * All platforms: track long-lived children and terminate them on graceful
    shutdown (SIGTERM / SIGINT / SIGBREAK / atexit). This also makes
    `docker stop` shut down cleanly instead of waiting for SIGKILL.

The module has no side effects at import time.
"""
import atexit
import os
import signal
import subprocess
import sys
import threading
from typing import Callable, List, Optional

IS_WINDOWS = os.name == "nt"

_job_handle = None  # Kept open for the life of the process; closing it kills the job.
_children_lock = threading.Lock()
_children: List[subprocess.Popen] = []
_atexit_registered = False


def _log(message: str) -> None:
    try:
        print(f"[process-guard] {message}", file=sys.stderr)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Windows Job Object
# ---------------------------------------------------------------------------
def _enable_windows_job() -> bool:
    global _job_handle
    import ctypes
    from ctypes import wintypes

    JobObjectExtendedLimitInformation = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(name, ctypes.c_ulonglong) for name in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        _log(f"CreateJobObject failed (winerror={ctypes.get_last_error()})")
        return False

    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                            ctypes.byref(info), ctypes.sizeof(info)):
        _log(f"SetInformationJobObject failed (winerror={ctypes.get_last_error()})")
        kernel32.CloseHandle(job)
        return False

    # Nested jobs are supported on Windows 8+, so this also works when the
    # launcher (Task Scheduler, a terminal) already placed us in a job.
    if not kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
        _log(f"AssignProcessToJobObject failed (winerror={ctypes.get_last_error()}); "
             "children will only be cleaned up on graceful shutdown")
        kernel32.CloseHandle(job)
        return False

    _job_handle = job  # Intentionally never closed: the OS closes it when we exit.
    return True


def enable_kill_children_on_exit() -> bool:
    """
    Ensure child processes die with this process even on hard termination.
    Windows: Job Object (returns True on success). Other platforms: no kernel
    equivalent is used (returns False); rely on graceful shutdown handlers.
    Idempotent.
    """
    if not IS_WINDOWS:
        return False
    if _job_handle is not None:
        return True
    try:
        return _enable_windows_job()
    except Exception as exc:  # never block server startup on this
        _log(f"job object setup error: {exc!r}")
        return False


# ---------------------------------------------------------------------------
# Graceful shutdown: tracked children
# ---------------------------------------------------------------------------
def register_child(proc: subprocess.Popen) -> subprocess.Popen:
    """Track a long-lived child so it is terminated on graceful shutdown."""
    global _atexit_registered
    with _children_lock:
        _children.append(proc)
        if not _atexit_registered:
            atexit.register(terminate_children)
            _atexit_registered = True
    return proc


def unregister_child(proc: subprocess.Popen) -> None:
    with _children_lock:
        try:
            _children.remove(proc)
        except ValueError:
            pass


def terminate_children(timeout: float = 3.0) -> int:
    """Terminate (then kill) every tracked child still running. Returns count signalled."""
    with _children_lock:
        procs = [p for p in _children if p.poll() is None]
        _children.clear()
    for p in procs:
        try:
            p.terminate()
        except Exception:
            pass
    for p in procs:
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                p.kill()
                p.wait(timeout=timeout)
            except Exception:
                pass
        except Exception:
            pass
    return len(procs)


def install_shutdown_signal_handlers(on_shutdown: Optional[Callable[[], None]] = None) -> None:
    """
    Turn SIGTERM (and SIGBREAK on Windows) into an orderly shutdown in the
    main thread: run `on_shutdown`, terminate tracked children, then raise
    KeyboardInterrupt so the caller's existing shutdown path runs.
    Must be called from the main thread.
    """
    def _handler(signum, _frame):
        _log(f"received signal {signum}; shutting down")
        if on_shutdown is not None:
            try:
                on_shutdown()
            except Exception:
                pass
        terminate_children()
        raise KeyboardInterrupt

    for name in ("SIGTERM", "SIGBREAK"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handler)
            except (ValueError, OSError):
                pass
