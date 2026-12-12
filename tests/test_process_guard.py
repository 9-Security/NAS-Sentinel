"""
Tests for nas-sentinel/process_guard.py (issue #14: orphaned ssh children).

The Windows tests hard-kill a parent (TerminateProcess, same as taskkill /f)
and check whether its child survives, with and without the Job Object.
The POSIX test checks graceful SIGTERM cleanup of registered children.
"""
import os
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path

from tests import conftest_path
import process_guard

HELPER = Path(__file__).resolve().parent / "helpers" / "guarded_parent.py"
APP_DIR = str(conftest_path.APP_DIR)
IS_WINDOWS = os.name == "nt"


def pid_alive(pid: int) -> bool:
    if IS_WINDOWS:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        SYNCHRONIZE = 0x00100000
        h = k32.OpenProcess(SYNCHRONIZE, False, pid)
        if not h:
            return False
        try:
            return k32.WaitForSingleObject(h, 0) == 0x102  # WAIT_TIMEOUT => still running
        finally:
            k32.CloseHandle(h)
    stat = Path(f"/proc/{pid}/stat")
    if stat.exists():
        try:
            return stat.read_text().rsplit(")", 1)[1].split()[0] != "Z"
        except (OSError, IndexError):
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], stdout=subprocess.PIPE, text=True).stdout.strip()
    return bool(out) and not out.startswith("Z")


def wait_until(predicate, timeout=10.0, interval=0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def force_kill_pid(pid: int) -> None:
    try:
        if IS_WINDOWS:
            subprocess.run(["taskkill", "/f", "/pid", str(pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            os.kill(pid, signal.SIGKILL)
    except Exception:
        pass


class GuardedParentMixin:
    def start_parent(self, job_mode: str, reg_mode: str):
        kwargs = {}
        if IS_WINDOWS:
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        parent = subprocess.Popen(
            [sys.executable, str(HELPER), APP_DIR, job_mode, reg_mode],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, **kwargs,
        )
        line = parent.stdout.readline().strip()
        if line == "JOB_FAILED" or not line.isdigit():
            parent.kill()
            self.fail(f"helper failed to start: {line!r} {parent.stderr.read()[-1000:]}")
        child_pid = int(line)
        self.addCleanup(force_kill_pid, child_pid)
        self.addCleanup(self._cleanup_parent, parent)
        self.assertTrue(pid_alive(child_pid))
        return parent, child_pid

    @staticmethod
    def _cleanup_parent(parent):
        if parent.poll() is None:
            parent.kill()
        parent.wait(timeout=10)
        parent.stdout.close()
        parent.stderr.close()


@unittest.skipUnless(IS_WINDOWS, "Windows Job Object behaviour")
class WindowsJobObjectTests(GuardedParentMixin, unittest.TestCase):
    def test_child_killed_when_parent_hard_killed(self):
        parent, child_pid = self.start_parent("job", "noregister")
        parent.kill()  # TerminateProcess == taskkill /f: no Python cleanup runs
        parent.wait(timeout=10)
        self.assertTrue(wait_until(lambda: not pid_alive(child_pid)),
                        "child survived hard kill of parent despite Job Object")

    def test_control_child_survives_without_job(self):
        # Proves the test above is meaningful: without the job the child is orphaned.
        parent, child_pid = self.start_parent("nojob", "noregister")
        parent.kill()
        parent.wait(timeout=10)
        time.sleep(1.0)
        self.assertTrue(pid_alive(child_pid), "control: expected orphaned child to survive")

    def test_enable_is_idempotent(self):
        # Runs in the test process itself: joining a kill-on-close job is harmless here.
        self.assertTrue(process_guard.enable_kill_children_on_exit())
        self.assertTrue(process_guard.enable_kill_children_on_exit())


@unittest.skipIf(IS_WINDOWS, "POSIX signal semantics")
class PosixGracefulShutdownTests(GuardedParentMixin, unittest.TestCase):
    def test_sigterm_terminates_registered_child(self):
        parent, child_pid = self.start_parent("job", "register")
        parent.send_signal(signal.SIGTERM)
        self.assertEqual(parent.wait(timeout=15), 0)
        self.assertTrue(wait_until(lambda: not pid_alive(child_pid)),
                        "registered child survived SIGTERM of parent")

    def test_enable_is_noop_off_windows(self):
        self.assertFalse(process_guard.enable_kill_children_on_exit())


class RegistryTests(unittest.TestCase):
    def _spawn_sleeper(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait(timeout=10)))
        return p

    def test_terminate_children_stops_registered(self):
        p = self._spawn_sleeper()
        process_guard.register_child(p)
        self.assertEqual(process_guard.terminate_children(), 1)
        self.assertIsNotNone(p.poll())

    def test_unregistered_child_left_alone(self):
        p = self._spawn_sleeper()
        process_guard.register_child(p)
        process_guard.unregister_child(p)
        process_guard.unregister_child(p)  # idempotent
        self.assertEqual(process_guard.terminate_children(), 0)
        self.assertIsNone(p.poll())

    def test_already_exited_child_not_counted(self):
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait(timeout=10)
        process_guard.register_child(p)
        self.assertEqual(process_guard.terminate_children(), 0)


if __name__ == "__main__":
    unittest.main()
