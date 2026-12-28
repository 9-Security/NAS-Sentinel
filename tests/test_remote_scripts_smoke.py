"""
Smoke tests for the scripts streamed to the NAS over SSH (`python3 -`).

They run on the NAS with DSM's bundled Python (3.8 on DSM 7.x), so CI runs
these on Linux across the supported Python matrix, including 3.8. They only
read system state; the inotify test writes solely inside a temporary HOME.
"""
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1] / "nas-sentinel"
COLLECTOR = APP_DIR / "collector_remote.py"
INOTIFY = APP_DIR / "inotify_stream_remote.py"

LINUX_ONLY = unittest.skipUnless(sys.platform.startswith("linux"), "remote scripts target Linux (DSM)")


@LINUX_ONLY
class CollectorSmokeTests(unittest.TestCase):
    def test_fast_mode_emits_expected_json_via_stdin(self):
        # Mirror production: script bytes piped to `python3 - fast`.
        proc = subprocess.run(
            [sys.executable, "-", "fast"],
            input=COLLECTOR.read_bytes(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace")[-2000:])
        data = json.loads(proc.stdout.decode("utf-8"))
        self.assertIsInstance(data, dict)
        for key in ("timestamp", "iso_time", "system", "network", "fim", "rootkit", "security"):
            self.assertIn(key, data)


@LINUX_ONLY
class InotifySmokeTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="nas-sentinel-home-")
        os.makedirs(os.path.join(self.home, ".ssh"))
        self.proc = subprocess.Popen(
            [sys.executable, "-u", str(INOTIFY)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={**os.environ, "HOME": self.home},
        )

    def tearDown(self):
        self.proc.kill()
        self.proc.wait(timeout=10)
        self.proc.stdout.close()
        self.proc.stderr.close()
        shutil.rmtree(self.home, ignore_errors=True)

    def _next_message(self, deadline):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        ready, _, _ = select.select([self.proc.stdout], [], [], remaining)
        if not ready:
            return None
        line = self.proc.stdout.readline()
        if not line:
            self.fail("inotify script exited: " + self.proc.stderr.read().decode("utf-8", "replace")[-2000:])
        return json.loads(line)

    def test_ready_then_authorized_keys_tamper_event(self):
        msg = self._next_message(time.monotonic() + 30)
        self.assertIsNotNone(msg, "no 'ready' message within 30s")
        self.assertEqual(msg.get("type"), "ready")
        self.assertGreaterEqual(msg.get("watches_count", 0), 1)

        target = os.path.join(self.home, ".ssh", "authorized_keys")
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("ssh-ed25519 AAAATEST ci-smoke\n")

        deadline = time.monotonic() + 15
        while True:
            msg = self._next_message(deadline)
            self.assertIsNotNone(msg, "no fs_event for authorized_keys within 15s")
            if msg.get("type") == "fs_event" and msg.get("path") == target:
                break
        self.assertEqual(msg.get("category"), "security_config")
        self.assertFalse(msg.get("is_delete"))
        self.assertTrue(any(f.startswith("IN_CREATE") or f.startswith("IN_MODIFY")
                            or f.startswith("IN_CLOSE_WRITE") for f in msg.get("flags", [])),
                        msg.get("flags"))


@LINUX_ONLY
class InotifyHangupTests(unittest.TestCase):
    """Issue #17: exit as soon as the SSH channel (stdout) closes, not on the next heartbeat."""

    # The heartbeat fallback fires after 20s (plus up to 10s poll granularity);
    # an exit well inside this window can only come from hang-up detection.
    EXIT_WITHIN = 5.0

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="nas-sentinel-home-")
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)

    def _start(self, stdout):
        proc = subprocess.Popen(
            [sys.executable, "-u", str(INOTIFY)],
            stdout=stdout,
            stderr=subprocess.PIPE,
            env={**os.environ, "HOME": self.home},
        )

        def _cleanup():
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
            proc.stderr.close()

        self.addCleanup(_cleanup)
        return proc

    @staticmethod
    def _read_ready_line(read_line):
        line = read_line()
        msg = json.loads(line)
        return msg.get("type")

    def _assert_exits_quickly(self, proc):
        started = time.monotonic()
        try:
            rc = proc.wait(timeout=self.EXIT_WITHIN)
        except subprocess.TimeoutExpired:
            self.fail(f"inotify script still running {self.EXIT_WITHIN}s after stdout was closed")
        elapsed = time.monotonic() - started
        stderr = proc.stderr.read().decode("utf-8", "replace")
        self.assertEqual(rc, 0, stderr[-2000:])
        self.assertNotIn("Traceback", stderr)
        self.assertLess(elapsed, self.EXIT_WITHIN)

    def _wait_ready(self, readable, read_line):
        ready, _, _ = select.select([readable], [], [], 30)
        self.assertTrue(ready, "no 'ready' message within 30s")
        self.assertEqual(self._read_ready_line(read_line), "ready")

    def test_exits_when_stdout_pipe_reader_closes(self):
        proc = self._start(subprocess.PIPE)
        self._wait_ready(proc.stdout, proc.stdout.readline)
        proc.stdout.close()  # pipe: the writer sees POLLERR
        self._assert_exits_quickly(proc)

    def test_exits_when_stdout_socket_peer_closes(self):
        ours, theirs = socket.socketpair()
        self.addCleanup(ours.close)
        try:
            proc = self._start(theirs)
        finally:
            theirs.close()
        reader = ours.makefile("rb")
        self._wait_ready(ours, reader.readline)
        reader.close()
        ours.close()  # socket: the peer sees POLLHUP
        self._assert_exits_quickly(proc)


if __name__ == "__main__":
    unittest.main()
